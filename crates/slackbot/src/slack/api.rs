//! The Slack Web API calls the bot makes. Errors are short strings that are
//! safe to show a model: never a token, never a response_url.

use std::time::Duration;

use serde_json::Value;

const API: &str = "https://slack.com/api";
const TIMEOUT: Duration = Duration::from_secs(15);

pub struct WebApi {
    client: reqwest::Client,
    base: String,
    bot_token: String,
    app_token: String,
    /// A person's token (xoxp-…): `send_as_me` posts as that person.
    user_token: Option<String>,
}

/// What `auth.test` says about a token.
#[derive(Debug, Clone)]
pub struct Identity {
    pub user_id: String,
    pub team_id: String,
    pub team: String,
    /// The workspace URL, `https://<name>.slack.com/`.
    pub url: String,
    /// From the `x-oauth-scopes` header.
    pub scopes: Vec<String>,
}

impl WebApi {
    pub fn new(bot_token: String, app_token: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("http client");
        Self {
            client,
            base: API.to_string(),
            bot_token,
            app_token,
            user_token: None,
        }
    }

    pub fn with_user_token(mut self, user_token: Option<String>) -> Self {
        self.user_token = user_token;
        self
    }

    /// Point the Web API calls at a fake server.
    #[cfg(test)]
    pub fn with_base(mut self, base: String) -> Self {
        self.base = base;
        self
    }

    /// POST a Web API method with a JSON body. One retry after a 429.
    async fn call(&self, token: &str, method: &str, body: &Value) -> Result<(Value, Vec<String>), String> {
        for attempt in 0..2 {
            let resp = self
                .client
                .post(format!("{}/{method}", self.base))
                .bearer_auth(token)
                .json(body)
                .send()
                .await
                .map_err(|e| format!("{method}: {}", e.without_url()))?;
            if resp.status().as_u16() == 429 && attempt == 0 {
                let wait = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1)
                    .min(30);
                tokio::time::sleep(Duration::from_secs(wait)).await;
                continue;
            }
            let scopes = resp
                .headers()
                .get("x-oauth-scopes")
                .and_then(|v| v.to_str().ok())
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let json: Value = resp
                .json()
                .await
                .map_err(|_| format!("{method}: response is not JSON"))?;
            if json.get("ok") != Some(&Value::Bool(true)) {
                let error = json
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown_error");
                return Err(format!("{method}: {error}"));
            }
            return Ok((json, scopes));
        }
        Err(format!("{method}: rate limited"))
    }

    /// The bot token's identity.
    pub async fn identity(&self) -> Result<Identity, String> {
        self.identity_of(&self.bot_token).await
    }

    /// The user token's identity, if there is one.
    pub async fn user_identity(&self) -> Result<Option<Identity>, String> {
        match &self.user_token {
            Some(token) => self.identity_of(token).await.map(Some),
            None => Ok(None),
        }
    }

    async fn identity_of(&self, token: &str) -> Result<Identity, String> {
        let (json, scopes) = self.call(token, "auth.test", &serde_json::json!({})).await?;
        let s = |k: &str| {
            json.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        Ok(Identity {
            user_id: s("user_id"),
            team_id: s("team_id"),
            team: s("team"),
            url: s("url"),
            scopes,
        })
    }

    /// A fresh Socket Mode WebSocket URL (`apps.connections.open`, app token).
    pub async fn open_connection(&self) -> Result<String, String> {
        let (json, _) = self
            .call(&self.app_token, "apps.connections.open", &serde_json::json!({}))
            .await?;
        json.get("url")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "apps.connections.open: no url".to_string())
    }

    /// `chat.postMessage`. Returns `(channel, ts)`; for a user id, `channel` is the DM id.
    pub async fn post_message(&self, body: &Value) -> Result<(String, String), String> {
        let (json, _) = self.call(&self.bot_token, "chat.postMessage", body).await?;
        Ok(channel_and_ts(&json))
    }

    /// `chat.postMessage` with the user token: the message is from that person.
    pub async fn post_message_as_user(&self, body: &Value) -> Result<(String, String), String> {
        let token = self.user_token.as_deref().ok_or("SLACK_USER_TOKEN is not set")?;
        let (json, _) = self.call(token, "chat.postMessage", body).await?;
        Ok(channel_and_ts(&json))
    }

    /// The bot's DM channel with a user (`conversations.open`, needs `im:write`).
    pub async fn open_dm(&self, user: &str) -> Result<String, String> {
        let (json, _) = self
            .call(
                &self.bot_token,
                "conversations.open",
                &serde_json::json!({ "users": user }),
            )
            .await?;
        json.pointer("/channel/id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "conversations.open: no channel".to_string())
    }

    /// `chat.update`. Returns `(channel, ts)`.
    pub async fn update_message(&self, body: &Value) -> Result<(String, String), String> {
        let (json, _) = self.call(&self.bot_token, "chat.update", body).await?;
        Ok(channel_and_ts(&json))
    }

    /// POST to a button click's `response_url` (no token: the URL is the credential).
    pub async fn respond(&self, response_url: &str, body: &Value) -> Result<(), String> {
        if !response_url.starts_with("https://hooks.slack.com/") {
            return Err("respond: unexpected response_url host".into());
        }
        let resp = self
            .client
            .post(response_url)
            .json(body)
            .send()
            .await
            .map_err(|e| format!("respond: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("respond: HTTP {}", resp.status().as_u16()));
        }
        // response_url answers {"ok":true} or a plain "ok"; an error body carries "error".
        let text = resp.text().await.unwrap_or_default();
        match serde_json::from_str::<Value>(&text) {
            Ok(json) if json.get("ok") == Some(&Value::Bool(false)) => Err(format!(
                "respond: {}",
                json.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown_error")
            )),
            _ => Ok(()),
        }
    }
}

fn channel_and_ts(json: &Value) -> (String, String) {
    let s = |k: &str| {
        json.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    (s("channel"), s("ts"))
}
