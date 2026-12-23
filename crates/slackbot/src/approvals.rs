//! `send_as_me` with the owner's approval.
//!
//! A message for anyone but the owner is never posted straight away. The bot
//! DMs the owner a preview with Send and Cancel buttons; only the owner's
//! Send click posts it, with the user token, as the owner. Each proposal is
//! used once: a second click, a click by someone else, or a click after
//! `TTL_SECS` posts nothing. The outcome is stored as an `approval` event.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::events::{random_hex, BotEvent, EventHub};
use crate::slack::api::WebApi;
use crate::slack::Incoming;
use crate::store::EventStore;

pub const APPROVE: &str = "send_as_me:approve";
pub const CANCEL: &str = "send_as_me:cancel";
const TTL_SECS: u64 = 48 * 3600;
/// Slack's limit for one section block's text, with room for the quote marks.
const CHUNK: usize = 2800;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Proposal {
    id: String,
    channel: String,
    text: String,
    #[serde(default)]
    thread_ts: Option<String>,
    created_unix: u64,
    preview_ts: String,
}

pub struct Approvals {
    api: Arc<WebApi>,
    store: Arc<EventStore>,
    hub: Option<Arc<EventHub>>,
    owner: String,
    owner_dm: String,
    /// `https://<workspace>.slack.com/`, for links to sent messages.
    workspace_url: String,
    path: Option<PathBuf>,
    pending: Mutex<HashMap<String, Proposal>>,
}

impl Approvals {
    pub fn new(
        api: Arc<WebApi>,
        store: Arc<EventStore>,
        hub: Option<Arc<EventHub>>,
        owner: String,
        owner_dm: String,
        workspace_url: String,
        path: Option<PathBuf>,
    ) -> Arc<Self> {
        let pending = path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|bytes| serde_json::from_slice::<Vec<Proposal>>(&bytes).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|p| (p.id.clone(), p))
            .collect();
        Arc::new(Self {
            api,
            store,
            hub,
            owner,
            owner_dm,
            workspace_url,
            path,
            pending: Mutex::new(pending),
        })
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().unwrap().len()
    }

    /// DM the owner a preview with Send and Cancel. Nothing goes to `channel` yet.
    pub async fn propose(&self, channel: &str, text: &str, thread_ts: Option<&str>) -> Result<Value, String> {
        let id = format!("prop_{}", random_hex(8));
        let header = format!("*Send as you* to {}{}?", target(channel), thread_note(thread_ts));
        let mut blocks = vec![section(&header)];
        blocks.extend(quote_blocks(text));
        blocks.push(json!({
            "type": "actions",
            "elements": [
                { "type": "button", "style": "primary", "action_id": APPROVE, "value": id,
                  "text": { "type": "plain_text", "text": "Send" } },
                { "type": "button", "style": "danger", "action_id": CANCEL, "value": id,
                  "text": { "type": "plain_text", "text": "Cancel" } },
            ],
        }));
        let body = json!({
            "channel": self.owner_dm,
            "text": format!("Send as you to {}? {}", target(channel), first_line(text)),
            "blocks": blocks,
        });
        let (preview_channel, preview_ts) = self.api.post_message(&body).await?;
        self.pending.lock().unwrap().insert(
            id.clone(),
            Proposal {
                id: id.clone(),
                channel: channel.to_string(),
                text: text.to_string(),
                thread_ts: thread_ts.map(str::to_string),
                created_unix: now(),
                preview_ts: preview_ts.clone(),
            },
        );
        self.persist();
        Ok(json!({
            "status": "pending",
            "proposal_id": id,
            "preview": { "channel": preview_channel, "ts": preview_ts },
            "note": "Posts only when the owner clicks Send. The outcome arrives as an approval event.",
        }))
    }

    /// Act on a stored interaction event if it is a Send or Cancel click.
    pub fn on_click(self: &Arc<Self>, record: &Value) {
        let action = record["action_id"].as_str().unwrap_or_default();
        if action != APPROVE && action != CANCEL {
            return;
        }
        let this = Arc::clone(self);
        let record = record.clone();
        tokio::spawn(async move { this.handle_click(&record).await });
    }

    async fn handle_click(&self, record: &Value) {
        let user = record["user"].as_str().unwrap_or_default();
        let id = record["value"].as_str().unwrap_or_default();
        if user != self.owner {
            tracing::warn!(%user, %id, "send_as_me click by someone other than the owner; ignored");
            return;
        }
        let Some(proposal) = self.take(id) else {
            tracing::info!(%id, "send_as_me click on a proposal already handled; ignored");
            return;
        };
        let to = target(&proposal.channel);
        let (decision, header, sent, error) = if now().saturating_sub(proposal.created_unix) > TTL_SECS {
            ("expired", format!("*Expired*, not sent to {to}."), None, None)
        } else if record["action_id"] == CANCEL {
            ("cancelled", format!("*Cancelled*, not sent to {to}."), None, None)
        } else {
            let mut body = json!({ "channel": proposal.channel, "text": proposal.text });
            if let Some(thread) = &proposal.thread_ts {
                body["thread_ts"] = thread.clone().into();
            }
            match self.api.post_message_as_user(&body).await {
                Ok((channel, ts)) => {
                    let link = self.link(&channel, &ts);
                    (
                        "sent",
                        format!("*Sent as you* to {to}. <{link}|View>"),
                        Some((channel, ts)),
                        None,
                    )
                }
                Err(e) => ("failed", format!("*Not sent* to {to}: `{e}`"), None, Some(e)),
            }
        };
        tracing::info!(%id, decision, "send_as_me decided");

        let mut blocks = vec![section(&header)];
        blocks.extend(quote_blocks(&proposal.text));
        let update = json!({
            "channel": self.owner_dm,
            "ts": proposal.preview_ts,
            "text": header,
            "blocks": blocks,
        });
        if let Err(e) = self.api.update_message(&update).await {
            tracing::warn!(error = %e, "could not update the preview");
        }

        let mut data = Map::new();
        data.insert("kind".into(), "approval".into());
        data.insert("proposal_id".into(), id.into());
        data.insert("decision".into(), decision.into());
        data.insert("target".into(), proposal.channel.clone().into());
        let channel = sent.as_ref().map_or(self.owner_dm.clone(), |(c, _)| c.clone());
        data.insert("channel".into(), channel.into());
        if let Some((_, ts)) = &sent {
            data.insert("ts".into(), ts.clone().into());
        }
        if let Some(e) = error {
            data.insert("error".into(), e.into());
        }
        let incoming = Incoming {
            kind: "approval",
            keys: vec![format!("approval:{id}")],
            data,
            response_url: None,
        };
        match self.store.append(incoming) {
            Ok(Some(record)) => {
                if let Some(hub) = &self.hub {
                    hub.publish(&BotEvent {
                        id: record["id"].as_str().unwrap_or_default().to_string(),
                        name: "approval".into(),
                        data: record,
                    });
                }
            }
            Ok(None) => {}
            Err(e) => tracing::error!(%e, "could not store the approval outcome"),
        }
    }

    /// Remove and return a pending proposal: a proposal is used at most once.
    fn take(&self, id: &str) -> Option<Proposal> {
        let taken = self.pending.lock().unwrap().remove(id);
        if taken.is_some() {
            self.persist();
        }
        taken
    }

    fn link(&self, channel: &str, ts: &str) -> String {
        format!(
            "{}archives/{channel}/p{}",
            self.workspace_url,
            ts.replace('.', "")
        )
    }

    fn persist(&self) {
        let Some(path) = &self.path else { return };
        let list: Vec<Proposal> = self.pending.lock().unwrap().values().cloned().collect();
        let tmp = path.with_extension("tmp");
        let written = serde_json::to_vec_pretty(&list)
            .map_err(std::io::Error::other)
            .and_then(|bytes| std::fs::write(&tmp, bytes))
            .and_then(|()| std::fs::rename(&tmp, path));
        if let Err(e) = written {
            tracing::warn!(%e, "could not save pending send_as_me proposals");
        }
    }
}

fn target(channel: &str) -> String {
    if crate::slack::is_user_id(channel) {
        format!("<@{channel}>")
    } else {
        format!("<#{channel}>")
    }
}

fn thread_note(thread_ts: Option<&str>) -> &'static str {
    if thread_ts.is_some() {
        " (thread reply)"
    } else {
        ""
    }
}

fn section(text: &str) -> Value {
    json!({ "type": "section", "text": { "type": "mrkdwn", "text": text } })
}

/// The message quoted, in as many sections as Slack's 3000-character limit needs.
fn quote_blocks(text: &str) -> Vec<Value> {
    let quoted: String = text.lines().map(|l| format!("> {l}\n")).collect();
    let mut blocks = Vec::new();
    let mut chunk = String::new();
    for line in quoted.split_inclusive('\n') {
        if chunk.len() + line.len() > CHUNK && !chunk.is_empty() {
            blocks.push(section(&chunk));
            chunk.clear();
        }
        // A single line longer than a chunk is cut on a character boundary.
        let mut rest = line;
        while rest.len() > CHUNK {
            let mut cut = CHUNK;
            while !rest.is_char_boundary(cut) {
                cut -= 1;
            }
            blocks.push(section(&rest[..cut]));
            rest = &rest[cut..];
        }
        chunk.push_str(rest);
    }
    if !chunk.is_empty() {
        blocks.push(section(&chunk));
    }
    blocks
}

fn first_line(text: &str) -> String {
    let line = text.lines().next().unwrap_or_default();
    match line.char_indices().nth(80) {
        Some((i, _)) => format!("{}…", &line[..i]),
        None => line.to_string(),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FakeSlack;

    async fn setup() -> (FakeSlack, Arc<Approvals>, Arc<EventStore>) {
        let fake = FakeSlack::start().await;
        let api = Arc::new(
            WebApi::new("xoxb-bot".into(), "xapp-app".into())
                .with_base(fake.base.clone())
                .with_user_token(Some("xoxp-user".into())),
        );
        let store = Arc::new(EventStore::open(None).unwrap());
        let approvals = Approvals::new(
            api,
            store.clone(),
            None,
            "U0OWNER01".into(),
            "D0OWNERDM".into(),
            "https://example.slack.com/".into(),
            None,
        );
        (fake, approvals, store)
    }

    fn click(action: &str, user: &str, id: &str) -> Value {
        json!({ "kind": "interaction", "action_id": action, "user": user, "value": id, "channel": "D0OWNERDM" })
    }

    #[tokio::test]
    async fn preview_goes_to_the_owner_and_send_posts_as_the_user_once() {
        let (fake, approvals, store) = setup().await;
        let r = approvals.propose("C0TARGET1", "hello team", None).await.unwrap();
        let id = r["proposal_id"].as_str().unwrap().to_string();
        let calls = fake.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].method, "chat.postMessage");
        assert_eq!(calls[0].token, "xoxb-bot");
        assert_eq!(calls[0].body["channel"], "D0OWNERDM");
        assert_eq!(approvals.pending_count(), 1);

        // Someone else clicks: nothing happens.
        approvals.handle_click(&click(APPROVE, "U0STRANGER", &id)).await;
        assert_eq!(fake.calls().len(), 1);
        assert_eq!(approvals.pending_count(), 1);

        approvals.handle_click(&click(APPROVE, "U0OWNER01", &id)).await;
        let calls = fake.calls();
        assert_eq!(calls[1].method, "chat.postMessage");
        assert_eq!(calls[1].token, "xoxp-user");
        assert_eq!(calls[1].body["channel"], "C0TARGET1");
        assert_eq!(calls[1].body["text"], "hello team");
        assert_eq!(calls[2].method, "chat.update");
        assert_eq!(calls[2].body["channel"], "D0OWNERDM");
        assert!(calls[2].body["text"]
            .as_str()
            .unwrap()
            .starts_with("*Sent as you*"));
        let (events, _) = store.since(0, 10, &["approval".into()]);
        assert_eq!(events[0]["decision"], "sent");

        // A second click is a no-op.
        approvals.handle_click(&click(APPROVE, "U0OWNER01", &id)).await;
        assert_eq!(fake.calls().len(), 3);
    }

    #[tokio::test]
    async fn cancel_posts_nothing() {
        let (fake, approvals, store) = setup().await;
        let r = approvals
            .propose("C0TARGET1", "hello", Some("1.1"))
            .await
            .unwrap();
        let id = r["proposal_id"].as_str().unwrap();
        approvals.handle_click(&click(CANCEL, "U0OWNER01", id)).await;
        let calls = fake.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].method, "chat.update");
        assert!(!calls.iter().any(|c| c.token == "xoxp-user"));
        let (events, _) = store.since(0, 10, &[]);
        assert_eq!(events[0]["decision"], "cancelled");
    }

    #[test]
    fn long_text_is_split_into_sections_under_the_limit() {
        let text = format!("{}\n{}", "a".repeat(5000), "b".repeat(10));
        let blocks = quote_blocks(&text);
        assert!(blocks.len() >= 2);
        for b in &blocks {
            assert!(b["text"]["text"].as_str().unwrap().len() <= CHUNK);
        }
        assert!(first_line("x".repeat(200).as_str()).ends_with('…'));
    }
}
