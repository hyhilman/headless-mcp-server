//! The Socket Mode loop: Slack pushes events and button clicks over a
//! WebSocket the bot opens, so nothing here listens on the internet.
//!
//! Each envelope is stored first and acked after. A failed store is not
//! acked, so Slack sends it again. When Slack asks to disconnect (it does so
//! every few hours), the next connection opens before the old one closes.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use super::api::WebApi;
use super::parse_envelope;
use crate::approvals::Approvals;
use crate::events::{BotEvent, EventHub};
use crate::store::EventStore;

/// This long with no frame (our pings get pongs) means the link is dead.
const READ_TIMEOUT: Duration = Duration::from_secs(120);
const PING_EVERY: Duration = Duration::from_secs(30);
/// How long `check` waits for Slack's `hello`.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BACKOFF_SECS: u64 = 60;

#[derive(Default)]
pub struct SocketStatus {
    pub connected: AtomicBool,
    pub connections: AtomicU64,
    pub last_frame_unix: AtomicU64,
}

pub struct Socket {
    pub api: Arc<WebApi>,
    pub store: Arc<EventStore>,
    pub hub: Option<Arc<EventHub>>,
    pub bot_user_id: String,
    pub status: Arc<SocketStatus>,
    /// Acts on Send and Cancel clicks of send_as_me previews.
    pub approvals: Option<Arc<Approvals>>,
}

enum Signal {
    /// Got `hello`: the connection works, reset the backoff.
    Healthy,
    /// Slack asked to reconnect: open the next one now.
    Refresh,
    /// The connection failed or closed without notice.
    Lost,
}

impl Socket {
    /// Run forever, keeping one live connection.
    pub async fn run(self: Arc<Self>) {
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.clone().spawn_connection(tx.clone());
        let mut failures: u32 = 0;
        while let Some(signal) = rx.recv().await {
            match signal {
                Signal::Healthy => failures = 0,
                Signal::Refresh => self.clone().spawn_connection(tx.clone()),
                Signal::Lost => {
                    self.status.connected.store(false, Ordering::SeqCst);
                    failures = failures.saturating_add(1);
                    let wait = (1u64 << failures.min(6)).min(MAX_BACKOFF_SECS);
                    tracing::warn!(wait, "socket mode connection lost; reconnecting");
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                    self.clone().spawn_connection(tx.clone());
                }
            }
        }
    }

    /// Run one connection. A panic inside it still counts as lost, so the
    /// supervisor never waits on a connection that is gone.
    fn spawn_connection(self: Arc<Self>, tx: mpsc::UnboundedSender<Signal>) {
        let inner_tx = tx.clone();
        let task = tokio::spawn(async move { self.read_loop(&inner_tx).await });
        tokio::spawn(async move {
            match task.await {
                Ok(true) => {} // replaced: the next connection is already open
                Ok(false) => {
                    let _ = tx.send(Signal::Lost);
                }
                Err(e) => {
                    tracing::error!(%e, "socket mode connection task died");
                    let _ = tx.send(Signal::Lost);
                }
            }
        });
    }

    /// Returns whether Slack asked for this connection to be replaced.
    async fn read_loop(&self, tx: &mpsc::UnboundedSender<Signal>) -> bool {
        let url = match self.api.open_connection().await {
            Ok(url) => url,
            Err(e) => {
                tracing::warn!(error = %e, "cannot open a socket mode connection");
                return false;
            }
        };
        let mut ws = match tokio_tungstenite::connect_async(url.as_str()).await {
            Ok((ws, _)) => ws,
            Err(e) => {
                tracing::warn!(error = %e, "socket mode connect failed");
                return false;
            }
        };
        self.status.connections.fetch_add(1, Ordering::SeqCst);
        let mut replaced = false;
        let mut ping = tokio::time::interval(PING_EVERY);
        ping.tick().await;
        let mut last_frame = tokio::time::Instant::now();
        loop {
            let next = tokio::select! {
                next = ws.next() => next,
                _ = ping.tick() => {
                    if last_frame.elapsed() > READ_TIMEOUT {
                        tracing::warn!("no frame from slack for {}s", READ_TIMEOUT.as_secs());
                        break;
                    }
                    if let Err(e) = ws.send(Message::Ping(Vec::new())).await {
                        tracing::warn!(error = %e, "ping failed");
                        break;
                    }
                    continue;
                }
            };
            let frame = match next {
                None => break,
                Some(Err(e)) => {
                    tracing::warn!(error = %e, "socket mode read failed");
                    break;
                }
                Some(Ok(frame)) => frame,
            };
            last_frame = tokio::time::Instant::now();
            self.status.last_frame_unix.store(now(), Ordering::SeqCst);
            let text = match frame {
                Message::Text(text) => text,
                Message::Close(_) => break,
                _ => continue,
            };
            let Ok(envelope) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            match envelope.get("type").and_then(Value::as_str) {
                Some("hello") => {
                    self.status.connected.store(true, Ordering::SeqCst);
                    tracing::info!("socket mode connected");
                    let _ = tx.send(Signal::Healthy);
                }
                Some("disconnect") => {
                    let reason = envelope.get("reason").and_then(Value::as_str).unwrap_or("?");
                    tracing::info!(reason, "slack asked to reconnect");
                    if !replaced {
                        replaced = true;
                        let _ = tx.send(Signal::Refresh);
                    }
                }
                _ => {
                    let Some(envelope_id) = envelope.get("envelope_id").and_then(Value::as_str) else {
                        continue;
                    };
                    if let Err(e) = self.keep(&envelope) {
                        tracing::error!(%e, "could not store an event; not acking so slack retries");
                        continue;
                    }
                    let ack = serde_json::json!({ "envelope_id": envelope_id }).to_string();
                    if let Err(e) = ws.send(Message::Text(ack)).await {
                        tracing::warn!(error = %e, "ack failed");
                        break;
                    }
                }
            }
        }
        replaced
    }

    /// Store a kept event and publish it. Envelopes we do not keep are fine to ack.
    fn keep(&self, envelope: &Value) -> std::io::Result<()> {
        let Some(incoming) = parse_envelope(envelope, &self.bot_user_id) else {
            return Ok(());
        };
        let name = incoming.kind;
        let Some(record) = self.store.append(incoming)? else {
            return Ok(()); // a retry, or the same message seen twice
        };
        let id = record["id"].as_str().unwrap_or_default().to_string();
        tracing::info!(%id, kind = name, "event stored");
        if let Some(approvals) = &self.approvals {
            approvals.on_click(&record);
        }
        if let Some(hub) = &self.hub {
            hub.publish(&BotEvent {
                id,
                name: name.to_string(),
                data: record,
            });
        }
        Ok(())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Open a Socket Mode connection and wait for Slack's `hello`: proves the app
/// token, Socket Mode, and the WebSocket TLS path all work.
pub async fn check_hello(api: &WebApi) -> Result<(), String> {
    let url = api.open_connection().await?;
    let (mut ws, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .map_err(|e| format!("websocket connect: {e}"))?;
    let hello = tokio::time::timeout(HELLO_TIMEOUT, async {
        while let Some(frame) = ws.next().await {
            if let Ok(Message::Text(text)) = frame {
                let envelope: Value = serde_json::from_str(&text).unwrap_or_default();
                if envelope.get("type").and_then(Value::as_str) == Some("hello") {
                    return true;
                }
            }
        }
        false
    })
    .await;
    let _ = ws.close(None).await;
    match hello {
        Ok(true) => Ok(()),
        Ok(false) => Err("websocket closed before hello".into()),
        Err(_) => Err(format!("no hello within {}s", HELLO_TIMEOUT.as_secs())),
    }
}
