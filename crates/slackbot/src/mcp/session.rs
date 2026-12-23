//! Request dispatch, cut down from mcp-cli's session: tools and MCP Events,
//! no resources, no logins.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;

use super::jsonrpc::{
    JsonRpcError, JsonRpcErrorResponse, JsonRpcMessage, JsonRpcRequest, JsonRpcSuccessResponse,
};
use super::protocol::{
    add_cache_hints, mark_complete, RequestCtx, LEGACY_PROTOCOL_VERSION, META_SERVER_INFO,
    MODERN_PROTOCOL_VERSIONS,
};
use crate::events::EventHub;
use crate::tools::{descriptors, Tools};

const INSTRUCTIONS: &str = "A Slack bot. send_message posts as the bot (a user id posts in the bot's DM \
with that person). Mentions of the bot, DMs to it and clicks on its buttons are stored as events: read \
them with the events tool, or subscribe to the mention, dm and interaction events. Answer a click with \
respond and the event id.";

pub struct McpSession {
    tools: Arc<Tools>,
    events: Option<Arc<EventHub>>,
    initialized: AtomicBool,
}

impl McpSession {
    pub fn new(tools: Arc<Tools>, events: Option<Arc<EventHub>>) -> Self {
        Self {
            tools,
            events,
            initialized: AtomicBool::new(false),
        }
    }

    /// One incoming message. `Some` for a request (always a reply), `None` otherwise.
    pub async fn handle(&self, message: JsonRpcMessage) -> Option<JsonRpcMessage> {
        match message {
            JsonRpcMessage::Request(request) => Some(self.handle_request(request).await),
            JsonRpcMessage::Notification(n) => {
                tracing::debug!(method = %n.method, "notification");
                None
            }
            JsonRpcMessage::SuccessResponse(_) | JsonRpcMessage::ErrorResponse(_) => None,
        }
    }

    async fn handle_request(&self, request: JsonRpcRequest) -> JsonRpcMessage {
        match self.dispatch(&request).await {
            Ok(value) => JsonRpcMessage::SuccessResponse(JsonRpcSuccessResponse::new(request.id, value)),
            Err(error) => {
                tracing::debug!(method = %request.method, code = error.code, "request failed");
                JsonRpcMessage::ErrorResponse(JsonRpcErrorResponse::new(Some(request.id), error))
            }
        }
    }

    async fn dispatch(&self, request: &JsonRpcRequest) -> Result<Value, JsonRpcError> {
        let ctx = RequestCtx::from_params(request.params.as_ref());
        ctx.check_version()?;
        let params = request.params.as_ref();
        let mut result = match request.method.as_str() {
            "server/discover" => Ok(self.discover()),
            "initialize" if !ctx.is_modern() => Ok(self.initialize()),
            "ping" => Ok(serde_json::json!({})),
            method => {
                self.require_initialized(&ctx)?;
                match (method, &self.events) {
                    ("tools/list", _) => Ok(serde_json::json!({ "tools": descriptors() })),
                    ("tools/call", _) => self.tools_call(params).await,
                    ("events/list", Some(hub)) => Ok(hub.list()),
                    ("events/subscribe", Some(hub)) => hub.subscribe(params).await,
                    ("events/unsubscribe", Some(hub)) => hub.unsubscribe(params),
                    (other, _) => Err(JsonRpcError::method_not_found(format!("unknown method: {other}"))),
                }
            }
        };
        if ctx.is_modern() {
            if let Ok(value) = &mut result {
                mark_complete(value);
                add_cache_hints(&request.method, value);
            }
        }
        result
    }

    fn capabilities(&self) -> Value {
        let mut caps = serde_json::json!({ "tools": { "listChanged": false } });
        if self.events.is_some() {
            caps["events"] = serde_json::json!({});
        }
        caps
    }

    fn server_info(&self) -> Value {
        serde_json::json!({ "name": "slackbot", "version": env!("CARGO_PKG_VERSION") })
    }

    fn discover(&self) -> Value {
        serde_json::json!({
            "supportedVersions": MODERN_PROTOCOL_VERSIONS,
            "capabilities": self.capabilities(),
            "_meta": { META_SERVER_INFO: self.server_info() },
            "instructions": INSTRUCTIONS,
        })
    }

    fn initialize(&self) -> Value {
        self.initialized.store(true, Ordering::SeqCst);
        serde_json::json!({
            "protocolVersion": LEGACY_PROTOCOL_VERSION,
            "serverInfo": self.server_info(),
            "capabilities": self.capabilities(),
            "instructions": INSTRUCTIONS,
        })
    }

    /// Legacy requests need `initialize` first; modern requests are stateless.
    fn require_initialized(&self, ctx: &RequestCtx) -> Result<(), JsonRpcError> {
        if ctx.is_modern() || self.initialized.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(JsonRpcError::invalid_request(
                "session is not initialized; call \"initialize\" first",
            ))
        }
    }

    async fn tools_call(&self, params: Option<&Value>) -> Result<Value, JsonRpcError> {
        let params: ToolCallParams = params
            .ok_or_else(|| JsonRpcError::invalid_params("\"tools/call\" requires params"))
            .and_then(|p| {
                serde_json::from_value(p.clone())
                    .map_err(|e| JsonRpcError::invalid_params(format!("invalid \"tools/call\" params: {e}")))
            })?;
        let args = params.arguments.unwrap_or_else(|| serde_json::json!({}));
        Ok(match self.tools.call(&params.name, &args).await {
            Ok(structured) => serde_json::json!({
                "content": [{ "type": "text", "text": structured.to_string() }],
                "isError": false,
                "structuredContent": structured,
            }),
            Err(message) => {
                tracing::info!(tool = %params.name, error = %message, "tool failed");
                serde_json::json!({ "content": [{ "type": "text", "text": message }], "isError": true })
            }
        })
    }
}

#[derive(Debug, Deserialize)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::Approvals;
    use crate::events::EventsConfig;
    use crate::mcp::jsonrpc::JsonRpcId;
    use crate::slack::api::{Identity, WebApi};
    use crate::slack::socket::SocketStatus;
    use crate::store::EventStore;
    use crate::testutil::FakeSlack;
    use crate::tools::Tools;
    use serde_json::json;

    const OWNER: &str = "U0OWNER01";
    const OWNER_DM: &str = "D0123ABCD";

    /// Tools against a fake Slack. `user_token` turns send_as_me on.
    fn tools_for(fake: &FakeSlack, user_token: bool) -> Tools {
        let api = Arc::new(
            WebApi::new("xoxb-bot".into(), "xapp-app".into())
                .with_base(fake.base.clone())
                .with_user_token(user_token.then(|| "xoxp-user".to_string())),
        );
        let store = Arc::new(EventStore::open(None).unwrap());
        let approvals = user_token.then(|| {
            Approvals::new(
                api.clone(),
                store.clone(),
                None,
                OWNER.into(),
                OWNER_DM.into(),
                "https://example.slack.com/".into(),
                None,
            )
        });
        Tools {
            api,
            store,
            status: Arc::new(SocketStatus::default()),
            identity: Identity {
                user_id: "U0BOT0001".into(),
                team_id: "T0TEAM001".into(),
                team: "test".into(),
                url: "https://example.slack.com/".into(),
                scopes: vec![],
            },
            owner: OWNER.into(),
            owner_dm: OWNER_DM.into(),
            approvals,
        }
    }

    fn session(tools: Tools) -> McpSession {
        McpSession::new(Arc::new(tools), Some(EventHub::new(EventsConfig::default())))
    }

    async fn call(s: &McpSession, id: i64, method: &str, params: Value) -> Value {
        let request = JsonRpcRequest::new(JsonRpcId::Number(id), method, Some(params));
        match s.handle(JsonRpcMessage::Request(request)).await.unwrap() {
            JsonRpcMessage::SuccessResponse(r) => r.result,
            other => panic!("{method}: {other:?}"),
        }
    }

    async fn tool(s: &McpSession, name: &str, args: Value) -> Value {
        call(s, 9, "tools/call", json!({ "name": name, "arguments": args })).await
    }

    #[tokio::test]
    async fn advertises_events_and_lists_tools() {
        let fake = FakeSlack::start().await;
        let s = session(tools_for(&fake, true));
        let init = call(&s, 1, "initialize", json!({})).await;
        // The hub's backends_with("events") needs this key to forward events/*.
        assert!(init["capabilities"]["events"].is_object());
        let tools = call(&s, 2, "tools/list", json!({})).await;
        assert_eq!(tools["tools"].as_array().unwrap().len(), 6);
        let events = call(&s, 3, "events/list", json!({})).await;
        let names: Vec<&str> = events["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["approval", "dm", "interaction", "mention"]);
        let read = tool(&s, "events", json!({ "since": 0 })).await;
        assert_eq!(read["isError"], false);
        assert_eq!(read["structuredContent"]["next"], 0);
        let r = tool(&s, "respond", json!({ "event_id": "evt_1", "text": "ok" })).await;
        assert_eq!(r["isError"], true);
    }

    #[tokio::test]
    async fn the_bot_posts_only_to_its_owner() {
        let fake = FakeSlack::start().await;
        let s = session(tools_for(&fake, true));
        call(&s, 1, "initialize", json!({})).await;
        for channel in [OWNER, OWNER_DM] {
            let r = tool(&s, "send_message", json!({ "channel": channel, "text": "hi" })).await;
            assert_eq!(r["isError"], false, "{r}");
        }
        let r = tool(
            &s,
            "send_message",
            json!({ "channel": "C0OTHER01", "text": "hi" }),
        )
        .await;
        assert_eq!(r["isError"], true);
        assert!(r["content"][0]["text"].as_str().unwrap().contains("send_as_me"));
        let r = tool(
            &s,
            "update_message",
            json!({ "channel": "C0OTHER01", "ts": "1.1", "text": "x" }),
        )
        .await;
        assert_eq!(r["isError"], true);
        let r = tool(
            &s,
            "update_message",
            json!({ "channel": OWNER_DM, "ts": "1.1", "text": "x" }),
        )
        .await;
        assert_eq!(r["isError"], false, "{r}");
        // Every post went to the owner's DM, with the bot token.
        for c in fake.calls() {
            assert_eq!(c.body["channel"], OWNER_DM);
            assert_eq!(c.token, "xoxb-bot");
        }
    }

    #[tokio::test]
    async fn send_as_me_only_proposes() {
        let fake = FakeSlack::start().await;
        let s = session(tools_for(&fake, true));
        call(&s, 1, "initialize", json!({})).await;
        let r = tool(
            &s,
            "send_as_me",
            json!({ "channel": "C0OTHER01", "text": "hello team" }),
        )
        .await;
        assert_eq!(r["isError"], false, "{r}");
        assert_eq!(r["structuredContent"]["status"], "pending");
        let calls = fake.calls();
        assert_eq!(calls.len(), 1, "only the preview, nothing to the target");
        assert_eq!(calls[0].body["channel"], OWNER_DM);
        assert_eq!(calls[0].token, "xoxb-bot");

        let r = tool(&s, "send_as_me", json!({ "channel": OWNER, "text": "x" })).await;
        assert_eq!(r["isError"], true);

        let off = session(tools_for(&fake, false));
        call(&off, 1, "initialize", json!({})).await;
        let r = tool(&off, "send_as_me", json!({ "channel": "C0OTHER01", "text": "x" })).await;
        assert_eq!(r["isError"], true);
        assert!(r["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("SLACK_USER_TOKEN"));
    }
}
