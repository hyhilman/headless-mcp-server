//! The MCP tools: send_message, send_as_me, update_message, respond, events,
//! status. Through the hub they read as `slackbot_<tool>`.
//!
//! The bot speaks only to its owner. Anything for anyone else goes through
//! `send_as_me`, which the owner approves with a click before it posts as them.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use serde_json::{json, Value};

use crate::approvals::Approvals;
use crate::events::iso8601;
use crate::slack::api::{Identity, WebApi};
use crate::slack::socket::SocketStatus;
use crate::slack::{is_channel_id, is_user_id};
use crate::store::EventStore;

const MAX_TEXT: usize = 40_000;
const MAX_LIMIT: u64 = 200;

pub struct Tools {
    pub api: Arc<WebApi>,
    pub store: Arc<EventStore>,
    pub status: Arc<SocketStatus>,
    pub identity: Identity,
    /// The one person the bot posts to (U…), and the bot's DM with them (D…).
    pub owner: String,
    pub owner_dm: String,
    /// `None` when SLACK_USER_TOKEN is not set: send_as_me is off.
    pub approvals: Option<Arc<Approvals>>,
}

pub fn descriptors() -> Value {
    let blocks = json!({
        "type": "array",
        "items": { "type": "object" },
        "description": "Block Kit blocks. Buttons come back as interaction events. Keep `text` as the fallback.",
    });
    json!([
        {
            "name": "send_message",
            "description": "Post as the bot, in its DM with the owner (the only place it posts). Pass the \
                owner's user id or the DM channel id. Returns the channel and ts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "channel": { "type": "string" },
                    "text": { "type": "string" },
                    "thread_ts": { "type": "string", "description": "Reply in this thread." },
                    "blocks": blocks,
                },
                "required": ["channel", "text"],
                "additionalProperties": false,
            },
        },
        {
            "name": "send_as_me",
            "description": "Post as the owner to anyone else (a channel id or a user id). It does not post \
                now: the bot DMs the owner a preview with Send and Cancel, and only the owner's Send click \
                posts it, as the owner. Returns a proposal id; the outcome arrives as an approval event.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "channel": { "type": "string" },
                    "text": { "type": "string" },
                    "thread_ts": { "type": "string", "description": "Reply in this thread." },
                },
                "required": ["channel", "text"],
                "additionalProperties": false,
            },
        },
        {
            "name": "update_message",
            "description": "Replace the text (and blocks) of a bot message in the owner's DM.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "channel": { "type": "string", "description": "The DM channel id, as send_message returned it." },
                    "ts": { "type": "string" },
                    "text": { "type": "string" },
                    "blocks": blocks,
                },
                "required": ["channel", "ts", "text"],
                "additionalProperties": false,
            },
        },
        {
            "name": "respond",
            "description": "Answer a button click (an interaction event) within 30 minutes of it. By default \
                posts a new message in the same place; replace_original edits the clicked message instead.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "event_id": { "type": "string", "description": "The interaction event's id (evt_…)." },
                    "text": { "type": "string" },
                    "blocks": blocks,
                    "replace_original": { "type": "boolean" },
                    "ephemeral": { "type": "boolean", "description": "Only the person who clicked sees it." },
                },
                "required": ["event_id", "text"],
                "additionalProperties": false,
            },
        },
        {
            "name": "events",
            "description": "Read stored mention, dm, interaction and approval events after a seq, oldest \
                first. Pass the returned `next` as `since` on the next call. Webhooks carry the same records.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "since": { "type": "integer", "minimum": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": MAX_LIMIT },
                    "kinds": {
                        "type": "array",
                        "items": { "type": "string", "enum": ["approval", "dm", "interaction", "mention"] },
                    },
                },
                "additionalProperties": false,
            },
        },
        {
            "name": "status",
            "description": "The bot's Slack identity, owner, scopes, Socket Mode state, pending send_as_me \
                proposals and newest event seq.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
        },
    ])
}

impl Tools {
    /// Run a tool. `Err` is a message for an `isError` result.
    pub async fn call(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "send_message" => self.send_message(args).await,
            "send_as_me" => self.send_as_me(args).await,
            "update_message" => self.update_message(args).await,
            "respond" => self.respond(args).await,
            "events" => self.events(args),
            "status" => Ok(self.status()),
            other => Err(format!("unknown tool: {other}")),
        }
    }

    fn is_owner(&self, channel: &str) -> bool {
        channel == self.owner || channel == self.owner_dm
    }

    async fn send_message(&self, args: &Value) -> Result<Value, String> {
        let channel = str_arg(args, "channel")?;
        if !self.is_owner(channel) {
            return Err(format!(
                "the bot posts only to its owner ({}); use send_as_me for anyone else",
                self.owner
            ));
        }
        let mut body = message_body(args)?;
        body["channel"] = self.owner_dm.clone().into();
        if let Some(thread) = args.get("thread_ts").and_then(Value::as_str) {
            body["thread_ts"] = thread.into();
        }
        let (channel, ts) = self.api.post_message(&body).await?;
        Ok(json!({ "channel": channel, "ts": ts }))
    }

    async fn send_as_me(&self, args: &Value) -> Result<Value, String> {
        let approvals = self
            .approvals
            .as_ref()
            .ok_or("send_as_me is off: SLACK_USER_TOKEN is not set")?;
        let channel = str_arg(args, "channel")?;
        if !(is_channel_id(channel) || is_user_id(channel)) {
            return Err("channel must be a channel id (C…, G…, D…) or a user id (U…)".into());
        }
        if self.is_owner(channel) {
            return Err("that is the owner: use send_message".into());
        }
        let text = str_arg(args, "text")?;
        if text.len() > MAX_TEXT {
            return Err(format!("text is longer than {MAX_TEXT} bytes"));
        }
        let thread = args.get("thread_ts").and_then(Value::as_str);
        approvals.propose(channel, text, thread).await
    }

    async fn update_message(&self, args: &Value) -> Result<Value, String> {
        let channel = str_arg(args, "channel")?;
        if channel != self.owner_dm {
            return Err(format!(
                "the bot edits only its DM with the owner ({})",
                self.owner_dm
            ));
        }
        let mut body = message_body(args)?;
        body["channel"] = channel.into();
        body["ts"] = str_arg(args, "ts")?.into();
        let (channel, ts) = self.api.update_message(&body).await?;
        Ok(json!({ "channel": channel, "ts": ts }))
    }

    async fn respond(&self, args: &Value) -> Result<Value, String> {
        let id = str_arg(args, "event_id")?;
        let (record, url) = self
            .store
            .response_target(id)
            .ok_or_else(|| format!("{id} is not a button click from the last 30 minutes"))?;
        let mut body = message_body(args)?;
        let flag = |k: &str| args.get(k).and_then(Value::as_bool).unwrap_or(false);
        body["replace_original"] = flag("replace_original").into();
        body["response_type"] = if flag("ephemeral") {
            "ephemeral"
        } else {
            "in_channel"
        }
        .into();
        if !flag("replace_original") {
            if let Some(thread) = record.get("thread_ts").or_else(|| record.get("ts")) {
                body["thread_ts"] = thread.clone();
            }
        }
        self.api.respond(&url, &body).await?;
        Ok(json!({ "event_id": id, "channel": record["channel"] }))
    }

    fn events(&self, args: &Value) -> Result<Value, String> {
        let since = args.get("since").and_then(Value::as_u64).unwrap_or(0);
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .clamp(1, MAX_LIMIT);
        let kinds: Vec<String> = args
            .get("kinds")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        let (events, next) = self.store.since(since, limit as usize, &kinds);
        Ok(json!({ "events": events, "next": next, "last_seq": self.store.last_seq() }))
    }

    fn status(&self) -> Value {
        let last = self.status.last_frame_unix.load(Ordering::SeqCst);
        json!({
            "connected": self.status.connected.load(Ordering::SeqCst),
            "connections": self.status.connections.load(Ordering::SeqCst),
            "last_frame_at": if last == 0 { Value::Null } else { iso8601(last).into() },
            "bot_user_id": self.identity.user_id,
            "team_id": self.identity.team_id,
            "team": self.identity.team,
            "scopes": self.identity.scopes,
            "owner": self.owner,
            "owner_dm": self.owner_dm,
            "send_as_me": self.approvals.is_some(),
            "pending_proposals": self.approvals.as_ref().map_or(0, |a| a.pending_count()),
            "last_seq": self.store.last_seq(),
        })
    }
}

fn str_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("'{key}' is required"))
}

/// `text` (required, the fallback) and optional `blocks`.
fn message_body(args: &Value) -> Result<Value, String> {
    let text = str_arg(args, "text")?;
    if text.len() > MAX_TEXT {
        return Err(format!("text is longer than {MAX_TEXT} bytes"));
    }
    let mut body = json!({ "text": text });
    match args.get("blocks") {
        None | Some(Value::Null) => {}
        Some(Value::Array(blocks)) => body["blocks"] = Value::Array(blocks.clone()),
        Some(_) => return Err("blocks must be an array".into()),
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors_are_six_named_tools() {
        let names: Vec<String> = descriptors()
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "send_message",
                "send_as_me",
                "update_message",
                "respond",
                "events",
                "status"
            ]
        );
    }

    #[test]
    fn message_body_checks_text_and_blocks() {
        assert!(message_body(&json!({})).is_err());
        assert!(message_body(&json!({ "text": "" })).is_err());
        assert!(message_body(&json!({ "text": "hi", "blocks": {} })).is_err());
        let b = message_body(&json!({ "text": "hi", "blocks": [{ "type": "divider" }] })).unwrap();
        assert_eq!(b["blocks"][0]["type"], "divider");
    }
}
