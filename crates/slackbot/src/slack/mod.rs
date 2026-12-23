//! Slack: the Web API client, the Socket Mode loop, and the pure parsing of
//! Socket Mode envelopes into stored events.

pub mod api;
pub mod socket;

use serde_json::{Map, Value};

/// A Slack conversation id: channel (`C`), private group (`G`) or DM (`D`).
pub fn is_channel_id(s: &str) -> bool {
    id_with_prefix(s, &['C', 'G', 'D'])
}

/// A Slack user id (`U`, or `W` on Enterprise Grid). `chat.postMessage` to a
/// user id posts in the bot's own DM with that user.
pub fn is_user_id(s: &str) -> bool {
    id_with_prefix(s, &['U', 'W'])
}

fn id_with_prefix(s: &str, prefixes: &[char]) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| prefixes.contains(&c))
        && (8..=20).contains(&s.len())
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// One event taken from an envelope, ready to store.
#[derive(Debug, Clone, PartialEq)]
pub struct Incoming {
    /// `mention`, `dm` or `interaction`.
    pub kind: &'static str,
    /// Dedupe keys: a retried envelope, or the same message seen as both an
    /// `app_mention` and a `message`, maps to a key already stored.
    pub keys: Vec<String>,
    /// The stored record, minus `seq`, `id` and `at`.
    pub data: Map<String, Value>,
    /// Kept inside the server, never in `data`: anyone holding it can edit the message.
    pub response_url: Option<String>,
}

/// Turn a Socket Mode envelope into an event to store, or `None` when it is
/// not one we keep (the bot's own messages, edits, joins, other types).
pub fn parse_envelope(envelope: &Value, bot_user_id: &str) -> Option<Incoming> {
    let payload = envelope.get("payload")?;
    match envelope.get("type")?.as_str()? {
        "events_api" => parse_event(payload, bot_user_id),
        "interactive" => parse_interaction(payload),
        _ => None,
    }
}

fn parse_event(payload: &Value, bot_user_id: &str) -> Option<Incoming> {
    let event = payload.get("event")?;
    let str_of = |k: &str| event.get(k).and_then(Value::as_str);
    // Bot posts (ours included) carry bot_id; edits, joins and the like carry a subtype.
    if event.get("bot_id").is_some() || event.get("subtype").is_some() {
        return None;
    }
    let user = str_of("user")?;
    if user == bot_user_id {
        return None;
    }
    let kind = match (str_of("type")?, str_of("channel_type")) {
        ("app_mention", _) => "mention",
        ("message", Some("im")) => "dm",
        _ => return None,
    };
    let channel = str_of("channel")?;
    let ts = str_of("ts")?;

    let mut keys = vec![format!("msg:{channel}:{ts}")];
    if let Some(id) = payload.get("event_id").and_then(Value::as_str) {
        keys.push(format!("ev:{id}"));
    }
    let mut data = Map::new();
    data.insert("kind".into(), kind.into());
    data.insert("channel".into(), channel.into());
    data.insert("user".into(), user.into());
    data.insert("ts".into(), ts.into());
    if let Some(thread) = str_of("thread_ts") {
        data.insert("thread_ts".into(), thread.into());
    }
    data.insert("text".into(), str_of("text").unwrap_or_default().into());
    Some(Incoming {
        kind,
        keys,
        data,
        response_url: None,
    })
}

fn parse_interaction(payload: &Value) -> Option<Incoming> {
    if payload.get("type")?.as_str()? != "block_actions" {
        return None;
    }
    let action = payload.get("actions")?.as_array()?.first()?;
    let action_ts = action.get("action_ts").and_then(Value::as_str)?;
    let user = payload.pointer("/user/id").and_then(Value::as_str)?;
    let channel = payload
        .pointer("/channel/id")
        .or_else(|| payload.pointer("/container/channel_id"))
        .and_then(Value::as_str)?;

    let mut data = Map::new();
    data.insert("kind".into(), "interaction".into());
    data.insert("channel".into(), channel.into());
    data.insert("user".into(), user.into());
    let message_ts = payload
        .pointer("/message/ts")
        .or_else(|| payload.pointer("/container/message_ts"))
        .and_then(Value::as_str);
    if let Some(ts) = message_ts {
        data.insert("ts".into(), ts.into());
    }
    if let Some(thread) = payload.pointer("/message/thread_ts").and_then(Value::as_str) {
        data.insert("thread_ts".into(), thread.into());
    }
    for (from, to) in [
        ("action_id", "action_id"),
        ("block_id", "block_id"),
        ("value", "value"),
    ] {
        if let Some(v) = action.get(from).and_then(Value::as_str) {
            data.insert(to.into(), v.into());
        }
    }
    Some(Incoming {
        kind: "interaction",
        keys: vec![format!("act:{user}:{action_ts}")],
        data,
        response_url: payload
            .get("response_url")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const BOT: &str = "U0BOT0001";

    fn events_api(event: Value) -> Value {
        json!({ "type": "events_api", "envelope_id": "env1",
                "payload": { "event_id": "Ev0001", "event": event } })
    }

    #[test]
    fn ids() {
        assert!(is_channel_id("C0123ABCD"));
        assert!(is_channel_id("D0123ABCD"));
        assert!(!is_channel_id("U0123ABCD"));
        assert!(!is_channel_id("C012"));
        assert!(!is_channel_id("general"));
        assert!(is_user_id("U0123ABCD"));
        assert!(!is_user_id("C0123ABCD"));
    }

    #[test]
    fn mention_is_kept_with_dedupe_keys() {
        let env = events_api(
            json!({ "type": "app_mention", "user": "U0HUMAN01", "channel": "C0123ABCD",
            "ts": "1700000000.000100", "thread_ts": "1700000000.000001", "text": "<@U0BOT0001> review this" }),
        );
        let got = parse_envelope(&env, BOT).unwrap();
        assert_eq!(got.kind, "mention");
        assert_eq!(got.keys, vec!["msg:C0123ABCD:1700000000.000100", "ev:Ev0001"]);
        assert_eq!(got.data["thread_ts"], "1700000000.000001");
        assert_eq!(got.data["text"], "<@U0BOT0001> review this");
        assert!(got.response_url.is_none());
    }

    #[test]
    fn dm_is_kept_but_channel_messages_are_not() {
        let dm = json!({ "type": "message", "channel_type": "im", "user": "U0HUMAN01",
            "channel": "D0123ABCD", "ts": "1.2", "text": "hi" });
        assert_eq!(parse_envelope(&events_api(dm), BOT).unwrap().kind, "dm");
        let chan = json!({ "type": "message", "channel_type": "channel", "user": "U0HUMAN01",
            "channel": "C0123ABCD", "ts": "1.2", "text": "hi" });
        assert!(parse_envelope(&events_api(chan), BOT).is_none());
    }

    #[test]
    fn own_and_bot_messages_and_edits_are_dropped() {
        let base = json!({ "type": "message", "channel_type": "im", "user": "U0HUMAN01",
            "channel": "D0123ABCD", "ts": "1.2", "text": "x" });
        let mut own = base.clone();
        own["user"] = json!(BOT);
        let mut bot = base.clone();
        bot["bot_id"] = json!("B0123");
        let mut edit = base.clone();
        edit["subtype"] = json!("message_changed");
        for e in [own, bot, edit] {
            assert!(parse_envelope(&events_api(e), BOT).is_none());
        }
    }

    #[test]
    fn button_click_keeps_response_url_out_of_data() {
        let env = json!({ "type": "interactive", "envelope_id": "env2", "payload": {
            "type": "block_actions",
            "user": { "id": "U0HUMAN01" },
            "channel": { "id": "D0123ABCD" },
            "message": { "ts": "1.5", "thread_ts": "1.1" },
            "response_url": "https://hooks.slack.com/actions/T/1/x",
            "actions": [{ "action_id": "rereview", "block_id": "b1", "value": "pr-42", "action_ts": "1.6" }],
        }});
        let got = parse_envelope(&env, BOT).unwrap();
        assert_eq!(got.kind, "interaction");
        assert_eq!(got.keys, vec!["act:U0HUMAN01:1.6"]);
        assert_eq!(got.data["action_id"], "rereview");
        assert_eq!(got.data["value"], "pr-42");
        assert_eq!(got.data["ts"], "1.5");
        assert_eq!(
            got.response_url.as_deref(),
            Some("https://hooks.slack.com/actions/T/1/x")
        );
        assert!(!serde_json::to_string(&got.data)
            .unwrap()
            .contains("hooks.slack.com"));
    }

    #[test]
    fn other_envelopes_are_ignored() {
        assert!(parse_envelope(&json!({ "type": "hello" }), BOT).is_none());
        assert!(parse_envelope(
            &json!({ "type": "interactive", "payload": { "type": "view_submission" } }),
            BOT
        )
        .is_none());
    }
}
