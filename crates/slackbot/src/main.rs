#![forbid(unsafe_code)]

//! slackbot-mcp: a Slack bot over Socket Mode, served as an MCP backend for
//! the headless-mcp hub. The MCP, transport and events code is copied from
//! mcp-cli.

mod approvals;
mod events;
mod mcp;
mod slack;
mod store;
mod tools;
mod transport;

#[cfg(test)]
mod testutil;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use crate::approvals::Approvals;
use crate::events::{EventHub, EventsConfig};
use crate::slack::api::WebApi;
use crate::slack::socket::{Socket, SocketStatus};
use crate::store::EventStore;
use crate::tools::Tools;

#[derive(Parser)]
#[command(name = "slackbot-mcp", version, about = "A Slack bot as an MCP backend")]
struct Args {
    /// Bot token (xoxb-…): posts and auth.test.
    #[arg(long, env = "SLACK_BOT_TOKEN", hide_env_values = true, global = true)]
    bot_token: Option<String>,
    /// User token (xoxp-…, chat:write user scope): send_as_me posts as that person. Optional.
    #[arg(long, env = "SLACK_USER_TOKEN", hide_env_values = true, global = true)]
    user_token: Option<String>,
    /// App-level token (xapp-…, connections:write): opens Socket Mode.
    #[arg(long, env = "SLACK_APP_TOKEN", hide_env_values = true, global = true)]
    app_token: Option<String>,
    /// The owner's user id (U…): the only person the bot DMs, who approves every send_as_me.
    /// The user token, if set, must be this person's.
    #[arg(long, env = "SLACKBOT_OWNER", global = true)]
    owner: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run Socket Mode and serve MCP over HTTP.
    Serve {
        /// Listen address. A non-loopback address needs SLACKBOT_MCP_TOKEN.
        #[arg(long, default_value = "127.0.0.1:8098")]
        http: SocketAddr,
        /// Bearer token the hub sends.
        #[arg(long, env = "SLACKBOT_MCP_TOKEN", hide_env_values = true)]
        mcp_token: Option<String>,
        /// Holds events.jsonl and subscriptions.json.
        #[arg(long, env = "SLACKBOT_DATA_DIR", default_value = "/data")]
        data_dir: PathBuf,
        /// Comma-separated webhook hosts allowed over http:// and on private addresses
        /// (the subscriber on this host). Any other callback must be public https.
        #[arg(long, env = "SLACKBOT_CALLBACK_HOSTS", default_value = "127.0.0.1")]
        callback_hosts: String,
    },
    /// Check both tokens: auth.test, the scopes, and that Socket Mode opens.
    Check,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("SLACKBOT_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    if let Err(e) = run(Args::parse()).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let bot_token = args
        .bot_token
        .filter(|t| t.starts_with("xoxb-"))
        .ok_or("SLACK_BOT_TOKEN is missing or not an xoxb- token")?;
    let app_token = args
        .app_token
        .filter(|t| t.starts_with("xapp-"))
        .ok_or("SLACK_APP_TOKEN is missing or not an xapp- token")?;
    let user_token = match args.user_token.filter(|t| !t.is_empty()) {
        Some(t) if !t.starts_with("xoxp-") => return Err("SLACK_USER_TOKEN is not an xoxp- token".into()),
        other => other,
    };
    let api = Arc::new(WebApi::new(bot_token, app_token).with_user_token(user_token));
    let owner = args
        .owner
        .filter(|o| slack::is_user_id(o))
        .ok_or("SLACKBOT_OWNER is missing or not a user id (U…)")?;
    let identity = api.identity().await?;
    let me = api.user_identity().await?;
    if let Some(me) = &me {
        if me.user_id != owner {
            return Err(format!(
                "SLACK_USER_TOKEN belongs to {}, not the owner {owner}",
                me.user_id
            )
            .into());
        }
    }
    let owner_dm = api.open_dm(&owner).await?;

    match args.command {
        Command::Check => {
            println!(
                "bot user {} in {} ({})",
                identity.user_id, identity.team, identity.team_id
            );
            println!("scopes: {}", identity.scopes.join(", "));
            for want in ["chat:write", "app_mentions:read", "im:history"] {
                if !identity.scopes.iter().any(|s| s == want) {
                    println!("missing scope: {want}");
                }
            }
            match &me {
                Some(me) if me.scopes.iter().any(|s| s == "chat:write") => {
                    println!("user token: {} (send_as_me on)", me.user_id)
                }
                Some(me) => println!("user token: {} but no chat:write user scope", me.user_id),
                None => println!("user token: not set (send_as_me off)"),
            }
            println!("owner: {owner}, bot DM {owner_dm}");
            slack::socket::check_hello(&api).await?;
            println!("socket mode: connected, hello received");
            Ok(())
        }
        Command::Serve {
            http,
            mcp_token,
            data_dir,
            callback_hosts,
        } => {
            tracing::info!(bot = %identity.user_id, team = %identity.team_id, "slack identity");
            if let Some(me) = &me {
                tracing::info!(user = %me.user_id, "send_as_me posts as this user");
            }
            let store = Arc::new(EventStore::open(Some(data_dir.join("events.jsonl")))?);
            let hub = EventHub::new(EventsConfig {
                store_path: Some(data_dir.join("subscriptions.json")),
                callback_hosts: split_list(&callback_hosts),
                ..EventsConfig::default()
            });
            let approvals = me.as_ref().map(|_| {
                Approvals::new(
                    api.clone(),
                    store.clone(),
                    Some(hub.clone()),
                    owner.clone(),
                    owner_dm.clone(),
                    identity.url.clone(),
                    Some(data_dir.join("proposals.json")),
                )
            });
            let status = Arc::new(SocketStatus::default());
            let socket = Arc::new(Socket {
                api: api.clone(),
                store: store.clone(),
                hub: Some(hub.clone()),
                bot_user_id: identity.user_id.clone(),
                status: status.clone(),
                approvals: approvals.clone(),
            });
            tokio::spawn(socket.run());

            tracing::info!(%owner, %owner_dm, "the bot posts only to its owner");
            let tools = Arc::new(Tools {
                api,
                store,
                status,
                identity,
                owner,
                owner_dm,
                approvals,
            });
            let session = Arc::new(mcp::McpSession::new(tools, Some(hub)));
            let token = mcp_token.filter(|t| !t.is_empty());
            if token.is_none() {
                tracing::warn!("SLACKBOT_MCP_TOKEN is not set; HTTP requests are not authenticated");
            }
            transport::http::run_http(session, http, token).await?;
            Ok(())
        }
    }
}

fn split_list(list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}
