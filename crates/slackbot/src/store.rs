//! The event log: every kept Slack event, in order, with a rising `seq`.
//!
//! Webhooks have no replay, so this log is the record: the `events` tool
//! reads it from a `seq`, and a subscriber that missed a webhook catches up
//! from it. One JSON line per event in `events.jsonl`; the newest
//! `MAX_KEPT` stay in memory and on disk.
//!
//! A click's `response_url` is kept in memory only, never in the log.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use crate::events::iso8601;
use crate::slack::Incoming;

const MAX_KEPT: usize = 5000;
/// Slack lets a response_url be used for 30 minutes.
const RESPONSE_URL_SECS: u64 = 30 * 60;

pub struct EventStore {
    path: Option<PathBuf>,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    records: VecDeque<Value>,
    next_seq: u64,
    keys: HashSet<String>,
    lines_on_disk: usize,
    response_urls: HashMap<String, (String, u64)>,
}

impl EventStore {
    /// Load the log from `path` (`None` = memory only, for tests).
    pub fn open(path: Option<PathBuf>) -> std::io::Result<Self> {
        let mut inner = Inner {
            next_seq: 1,
            ..Inner::default()
        };
        if let Some(p) = &path {
            if let Some(dir) = p.parent() {
                std::fs::create_dir_all(dir)?;
            }
            if let Ok(text) = std::fs::read_to_string(p) {
                for line in text.lines() {
                    if let Ok(record) = serde_json::from_str::<Value>(line) {
                        inner.lines_on_disk += 1;
                        inner.push(record);
                    }
                }
            }
        }
        Ok(Self {
            path,
            inner: Mutex::new(inner),
        })
    }

    /// Store an event. `Ok(None)` when a key says it is already stored.
    /// An `Err` means it was not written: do not ack the envelope, so Slack retries.
    pub fn append(&self, incoming: Incoming) -> std::io::Result<Option<Value>> {
        let mut inner = self.inner.lock().unwrap();
        if incoming.keys.iter().any(|k| inner.keys.contains(k)) {
            return Ok(None);
        }
        let seq = inner.next_seq;
        let id = format!("evt_{seq}");
        let now = now();
        let mut record = Map::new();
        record.insert("seq".into(), seq.into());
        record.insert("id".into(), id.clone().into());
        record.insert("at".into(), iso8601(now).into());
        record.extend(incoming.data);
        record.insert("keys".into(), incoming.keys.into());
        let record = Value::Object(record);

        if let Some(path) = &self.path {
            let mut line = serde_json::to_vec(&record).map_err(std::io::Error::other)?;
            line.push(b'\n');
            let mut file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
            file.write_all(&line)?;
            file.sync_data()?;
            inner.lines_on_disk += 1;
        }
        inner.push(record.clone());
        if let Some(url) = incoming.response_url {
            inner.response_urls.retain(|_, (_, exp)| *exp > now);
            inner.response_urls.insert(id, (url, now + RESPONSE_URL_SECS));
        }
        if inner.lines_on_disk > 2 * MAX_KEPT {
            self.compact(&mut inner);
        }
        Ok(Some(public(&record)))
    }

    /// Events with `seq > since`, oldest first, at most `limit`, of the given kinds
    /// (empty = all). Returns the events and the `seq` to pass next time.
    pub fn since(&self, since: u64, limit: usize, kinds: &[String]) -> (Vec<Value>, u64) {
        let inner = self.inner.lock().unwrap();
        let mut next = since;
        let mut out = Vec::new();
        for record in inner.records.iter() {
            let seq = record["seq"].as_u64().unwrap_or(0);
            if seq <= since {
                continue;
            }
            if out.len() == limit {
                break;
            }
            next = seq;
            let kind = record["kind"].as_str().unwrap_or_default();
            if kinds.is_empty() || kinds.iter().any(|k| k == kind) {
                out.push(public(record));
            }
        }
        (out, next)
    }

    /// The newest `seq`, 0 when empty.
    pub fn last_seq(&self) -> u64 {
        self.inner.lock().unwrap().next_seq - 1
    }

    /// The event's record and its live response_url, if it is a click within 30 minutes.
    pub fn response_target(&self, id: &str) -> Option<(Value, String)> {
        let inner = self.inner.lock().unwrap();
        let (url, exp) = inner.response_urls.get(id)?;
        if *exp <= now() {
            return None;
        }
        let record = inner.records.iter().find(|r| r["id"] == id)?;
        Some((public(record), url.clone()))
    }

    /// Rewrite the file with only the records kept in memory.
    fn compact(&self, inner: &mut Inner) {
        let Some(path) = &self.path else { return };
        let tmp = path.with_extension("tmp");
        let mut bytes = Vec::new();
        for record in &inner.records {
            if let Ok(line) = serde_json::to_vec(record) {
                bytes.extend(line);
                bytes.push(b'\n');
            }
        }
        match std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, path)) {
            Ok(()) => inner.lines_on_disk = inner.records.len(),
            Err(e) => tracing::warn!(%e, "event log compaction failed"),
        }
    }
}

impl Inner {
    fn push(&mut self, record: Value) {
        let seq = record["seq"].as_u64().unwrap_or(0);
        self.next_seq = self.next_seq.max(seq + 1);
        for key in record["keys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            self.keys.insert(key.to_string());
        }
        self.records.push_back(record);
        while self.records.len() > MAX_KEPT {
            if let Some(old) = self.records.pop_front() {
                for key in old["keys"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    self.keys.remove(key);
                }
            }
        }
    }
}

/// The record as callers see it: without the internal dedupe keys.
fn public(record: &Value) -> Value {
    let mut r = record.clone();
    if let Value::Object(obj) = &mut r {
        obj.remove("keys");
    }
    r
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

    fn incoming(kind: &'static str, key: &str, url: Option<&str>) -> Incoming {
        let mut data = Map::new();
        data.insert("kind".into(), kind.into());
        data.insert("channel".into(), "D0123ABCD".into());
        Incoming {
            kind,
            keys: vec![key.to_string()],
            data,
            response_url: url.map(str::to_string),
        }
    }

    #[test]
    fn dedupes_and_reads_from_a_seq() {
        let store = EventStore::open(None).unwrap();
        let a = store.append(incoming("dm", "k1", None)).unwrap().unwrap();
        assert_eq!(a["seq"], 1);
        assert_eq!(a["id"], "evt_1");
        assert!(a.get("keys").is_none());
        assert!(store.append(incoming("dm", "k1", None)).unwrap().is_none());
        store.append(incoming("mention", "k2", None)).unwrap();
        store.append(incoming("dm", "k3", None)).unwrap();

        let (all, next) = store.since(0, 10, &[]);
        assert_eq!(all.len(), 3);
        assert_eq!(next, 3);
        let (dms, next) = store.since(1, 10, &["dm".into()]);
        assert_eq!(dms.len(), 1);
        assert_eq!(dms[0]["seq"], 3);
        assert_eq!(next, 3);
        let (page, next) = store.since(0, 2, &[]);
        assert_eq!(page.len(), 2);
        assert_eq!(next, 2);
        let (none, next) = store.since(3, 10, &[]);
        assert!(none.is_empty());
        assert_eq!(next, 3);
    }

    #[test]
    fn survives_a_restart_and_keeps_dedupe() {
        let dir = std::env::temp_dir().join(format!("slackbot-store-{}", std::process::id()));
        let path = dir.join("events.jsonl");
        let _ = std::fs::remove_dir_all(&dir);
        {
            let store = EventStore::open(Some(path.clone())).unwrap();
            store
                .append(incoming("dm", "k1", Some("https://hooks.slack.com/x")))
                .unwrap();
            store.append(incoming("dm", "k2", None)).unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("hooks.slack.com"),
            "response_url must not reach the disk"
        );
        let store = EventStore::open(Some(path)).unwrap();
        assert_eq!(store.last_seq(), 2);
        assert!(store.append(incoming("dm", "k1", None)).unwrap().is_none());
        assert_eq!(
            store.append(incoming("dm", "k9", None)).unwrap().unwrap()["seq"],
            3
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn response_url_only_for_clicks() {
        let store = EventStore::open(None).unwrap();
        store
            .append(incoming("interaction", "a1", Some("https://hooks.slack.com/x")))
            .unwrap();
        store.append(incoming("dm", "k1", None)).unwrap();
        let (record, url) = store.response_target("evt_1").unwrap();
        assert_eq!(record["kind"], "interaction");
        assert_eq!(url, "https://hooks.slack.com/x");
        assert!(store.response_target("evt_2").is_none());
        assert!(store.response_target("evt_9").is_none());
    }
}
