# slackbot-mcp

The Slack bot as a backend of the MCP hub (`headless-mcp`). It posts as the bot, and it takes in
mentions, DMs and button clicks over Socket Mode (a WebSocket the bot opens to Slack, so nothing
listens on the internet). It replaces the hub's `slack` backend for posting and for anything that
needs a reply. The old `slack` backend stays for reads and for the skills that post today, and is
deprecated for new work.

The MCP, HTTP transport and events code is copied from `~/projects/me/mcp-cli`.

## Tools

Through the hub each reads as `slackbot_<tool>`, on the writer port `:9796` only
(`mcp__headless-mcp-writer__slackbot_*` in Claude Code).

| Tool | Does |
|---|---|
| `send_message` | Post as the bot, only in its DM with the owner (`SLACKBOT_OWNER`). Optional `thread_ts`, `blocks`. |
| `send_as_me` | For anyone else: the bot DMs the owner a preview with **Send** and **Cancel**. Only the owner's Send click posts it, as the owner (with `SLACK_USER_TOKEN`, no "Sent using Claude" label). The outcome is an `approval` event. |
| `update_message` | Replace the text and blocks of a bot message in the owner's DM. |
| `respond` | Answer a button click by its event id, within 30 minutes. `replace_original` edits the clicked message. |
| `events` | Read stored events after a `seq`, oldest first; pass the returned `next` back. |
| `status` | Bot identity, scopes, Socket Mode state, newest `seq`. |

## Events

Every kept event goes to `/data/events.jsonl` with a rising `seq`, then to MCP Events subscribers as
a signed webhook (Standard Webhooks, as in mcp-cli). The hub names them `slackbot.mention`,
`slackbot.dm` and `slackbot.interaction`. Webhooks have no replay, so a subscriber that was down
catches up with the `events` tool.

- `mention`: `app_mention` in a channel or thread.
- `dm`: a `message.im` to the bot.
- `interaction`: a `block_actions` click: `action_id`, `value`, `block_id`, and the clicked message.
- `approval`: the owner decided a `send_as_me` proposal: `decision` is `sent`, `cancelled`,
  `expired` or `failed`, with the target, and the sent message's `channel` and `ts`.

The bot's own posts, other bots, edits and joins are dropped. A retried envelope, or one message
seen twice, is stored once. An event is acked only after it is written, so a failed write makes
Slack send it again. A click's `response_url` stays in memory: it never reaches the log, a webhook
or a model.

## Slack app settings

- Socket Mode on, and an app-level token with `connections:write` (`SLACK_APP_TOKEN`).
- Bot scopes: `chat:write`, `app_mentions:read`, `im:history` (`SLACK_BOT_TOKEN`).
- Event subscriptions (bot events): `app_mention`, `message.im`.
- Interactivity on (no request URL is needed under Socket Mode).
- App Home: the Messages tab on, and "Allow users to send Slash commands and messages from the
  messages tab" ticked. Without the tick nobody can reply to the bot, and no `dm` event comes.

## Run

    cd compose/mcp
    # fill SLACK_BOT_TOKEN, SLACK_APP_TOKEN, SLACKBOT_MCP_TOKEN in .env
    docker compose --profile slackbot run --rm slackbot check   # scopes, and a Socket Mode hello
    make up ENV=slackbot

Then add the `[backends.slackbot]` block and the `[expose.backends.slackbot]` block of the `:9796`
port from
`headless-mcp.toml.example` to `headless-mcp.toml`, and force-recreate the hub.

The bot talks only to its owner. Anything for anyone else waits for the owner's click: a
proposal is used once, only the owner's click counts, and it expires after 48 hours. Pending
proposals live in `/data/proposals.json`, so a restart keeps them. The user token must be the
owner's, or the bot refuses to start.

`SLACKBOT_CALLBACK_HOSTS` lists the webhook hosts allowed over plain http and on private
addresses (default `127.0.0.1,10.200.0.1`: subscribers on this host). Any other callback must be
public https. The hub serves the bot's events only on `:9796`, the one port that exposes it.

Run one bot container at a time. Slack spreads events over every open Socket Mode connection, so
a forgotten test container takes a share of them.

## Develop

    cargo test
    cargo clippy --all-targets
