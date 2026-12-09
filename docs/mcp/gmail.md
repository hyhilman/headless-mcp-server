# Gmail MCP (Google)

## Provider Details
- **URL**: `https://gmailmcp.googleapis.com/mcp/v1` (Google's official remote server)
- **Auth**: OAuth2 authorization_code with PKCE, at `accounts.google.com`
- **Client**: your own Google Cloud OAuth client. Google has no dynamic registration
  (no `registration_endpoint`) and its token endpoint only takes `client_secret_post` or
  `client_secret_basic`, so neither the Slack trick (a public client) nor the Atlassian
  trick (RFC 7591) works here.
- **Tools list needs no token**: `initialize` and `tools/list` answer without a sign-in.
  Only `tools/call` returns 401.

## Google Cloud setup (once per client)
1. Make or pick a Google Cloud project. Enable the **Gmail API**.
2. Google Auth Platform → **Branding / Audience**: set up the consent screen. For a
   personal `gmail.com` account keep it in *Testing* and add yourself as a test user
   (testing-mode refresh tokens expire after 7 days; publish the app to stop that).
3. Google Auth Platform → **Clients** → *Create client*, type **Web application**:
   - Authorized redirect URI: `http://localhost:<callback_port>/callback`
   - Tick **Use this client for an AI-powered agent** (the Gmail MCP refuses other clients).
4. Copy the client ID and secret into the config below.

For a Workspace account, the domain admin may need to trust the client.

## Configuration
```toml
[backends.gmail]
transport = "http"
url = "https://gmailmcp.googleapis.com/mcp/v1"
namespace = "gmail"
connection_mode = "eager"

[backends.gmail.oauth2]
grant_type = "authorization_code"
client_id = "<id>.apps.googleusercontent.com"
client_secret = "<secret>"
scopes = "https://www.googleapis.com/auth/gmail.readonly"
callback_port = 9794
# Without these Google returns no refresh token and the login dies after 1 hour.
auth_params = { access_type = "offline", prompt = "consent" }

[[expose]]
port = 9797
label = "read-only"
[expose.backends.gmail]
tools_allow = [
  "search_threads", "get_thread", "get_message", "list_labels",
  "list_drafts", "get_draft", "list_filters",
]
```

Two accounts: two backends with their own ids (`gmail-work`, `gmail-personal`); the token
is stored per backend id. One client can serve both if both accounts may use it.

## Setup
`auth gmail` does not start the sign-in, because `tools/list` works without a token.
Make one call instead; its 401 starts the flow:

```bash
headless-mcp call gmail.list_labels
# open the printed URL, sign in, paste the redirect URL back
```

## Tools (30)
Read only (`readOnlyHint`): `search_threads`, `get_thread`, `get_message`, `list_labels`,
`list_drafts`, `get_draft`, `list_filters`.

Writes: `create_draft`, `update_draft`, `send_message`, `reply`, `forward`, `label_thread`,
`unlabel_thread`, `label_message`, `unlabel_message`, `update_message_labels`,
`apply_sensitive_thread_label`, `apply_sensitive_message_label`, `trash_thread`,
`untrash_thread`, `trash_message`, `untrash_message`, `mark_thread_spam`,
`unmark_thread_spam`, `mark_message_spam`, `unmark_message_spam`, `create_label`,
`update_label`, `create_filter`.

With the `gmail.readonly` scope Google refuses every write too, so a wrong allowlist still
cannot send mail.

## Notes
- `scopes` is space-separated; the hub percent-encodes every auth URL value.
- `auth_params` adds any extra query parameter to the authorization URL.
- `client_secret` is sent on the code exchange and on refresh (`client_secret_post`).
