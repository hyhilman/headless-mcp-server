//! A fake Slack Web API for tests: every method answers ok with a message in
//! D0123ABCD, and every call is recorded.

use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct Call {
    pub method: String,
    pub token: String,
    pub body: Value,
}

pub struct FakeSlack {
    pub base: String,
    calls: Arc<Mutex<Vec<Call>>>,
}

impl FakeSlack {
    pub async fn start() -> Self {
        let calls: Arc<Mutex<Vec<Call>>> = Arc::default();
        let app = axum::Router::new()
            .route(
                "/:method",
                axum::routing::post(
                    |State(calls): State<Arc<Mutex<Vec<Call>>>>,
                     Path(method): Path<String>,
                     headers: HeaderMap,
                     body: axum::body::Bytes| async move {
                        let token = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|v| v.strip_prefix("Bearer "))
                            .unwrap_or_default()
                            .to_string();
                        let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        calls.lock().unwrap().push(Call { method, token, body });
                        axum::Json(json!({ "ok": true, "channel": "D0123ABCD", "ts": "1700000000.000100" }))
                    },
                ),
            )
            .with_state(calls.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { base, calls }
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}
