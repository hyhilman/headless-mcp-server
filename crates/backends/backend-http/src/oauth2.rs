//! OAuth2 token management for HTTP backends.
//!
//! Supports:
//! - MCP OAuth2 automated discovery from 401 WWW-Authenticate headers
//! - Client credentials grant (machine-to-machine)
//! - Authorization code + PKCE grant (interactive, with local callback server)
//! - Automatic token refresh

use crate::token_store::{self, PersistedToken};
use headless_mcp_core::{BackendError, BackendErrorKind, OAuth2Config};
use headless_mcp_secrets::EncryptedFileSecretStore;
use serde::Deserialize;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// OAuth2 protected resource metadata (RFC 9728 / MCP spec).
#[derive(Debug, Clone, Deserialize)]
pub struct ResourceMetadata {
    pub resource: String,
    pub authorization_servers: Option<Vec<String>>,
    pub scopes_supported: Option<Vec<String>>,
    pub bearer_methods_supported: Option<Vec<String>>,
    pub resource_name: Option<String>,
}

/// OAuth2 authorization server metadata (RFC 8414).
#[derive(Debug, Clone, Deserialize)]
pub struct AuthServerMetadata {
    pub issuer: String,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    pub scopes_supported: Option<Vec<String>>,
    pub response_types_supported: Option<Vec<String>>,
    pub grant_types_supported: Option<Vec<String>>,
    pub code_challenge_methods_supported: Option<Vec<String>>,
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// The fully discovered OAuth2 metadata for a backend.
#[derive(Debug, Clone)]
pub struct DiscoveredOAuth2 {
    pub resource_metadata: ResourceMetadata,
    pub auth_server_metadata: AuthServerMetadata,
}

/// A cached OAuth2 access token with refresh capability.
#[derive(Debug, Clone)]
struct TokenCache {
    access_token: String,
    refresh_token: Option<String>,
    /// Dynamic client_id (needed for refresh when using dynamic registration).
    client_id: Option<String>,
    expires_at: Instant,
}

/// A failed refresh; `rejected` means the token endpoint refused the refresh token itself.
struct RefreshFailure {
    error: BackendError,
    rejected: bool,
}

impl From<BackendError> for RefreshFailure {
    fn from(error: BackendError) -> Self {
        Self {
            error,
            rejected: false,
        }
    }
}

/// Manages OAuth2 token lifecycle for an HTTP backend.
///
/// Share one per backend id: the refresh lock and the persisted token are per backend, so two
/// managers over one stored token race to rotate its refresh token.
pub struct OAuth2TokenManager {
    config: OAuth2Config,
    /// Where refreshed tokens are written, while the refresh lock is still held.
    store: Option<Arc<EncryptedFileSecretStore>>,
    /// Cached token.
    token_cache: Mutex<Option<TokenCache>>,
    /// Discovered metadata from 401 responses.
    discovered: StdMutex<Option<DiscoveredOAuth2>>,
    /// HTTP client for token requests.
    client: reqwest::Client,
    /// Singleflight: only one refresh at a time.
    refresh_lock: Mutex<()>,
}

impl OAuth2TokenManager {
    pub fn new(config: OAuth2Config) -> Self {
        Self::with_store(config, None)
    }

    pub fn with_store(config: OAuth2Config, store: Option<Arc<EncryptedFileSecretStore>>) -> Self {
        Self {
            config,
            store,
            token_cache: Mutex::new(None),
            discovered: StdMutex::new(None),
            client: reqwest::Client::new(),
            refresh_lock: Mutex::new(()),
        }
    }

    /// Test helper: load a token that is already expired.
    #[cfg(test)]
    pub fn set_cached_token(&self, access_token: &str, refresh_token: Option<&str>) {
        let mut cache = self.token_cache.try_lock().expect("token_cache");
        // Keep any dynamically registered client_id already in the cache. A refresh
        // token is only valid for the client it was issued to, and a DCR backend has
        // no client_id in config — so taking config's `None` here would strip the id
        // that set_dynamic_client_id just restored and make every refresh fail.
        let client_id = self
            .config
            .client_id
            .clone()
            .or_else(|| cache.as_ref().and_then(|c| c.client_id.clone()));
        *cache = Some(TokenCache {
            access_token: access_token.to_string(),
            refresh_token: refresh_token.map(|s| s.to_string()),
            client_id,
            expires_at: Instant::now(),
        });
    }

    /// Replace the cache with a stored token, keeping its real remaining life.
    ///
    /// Call with the refresh lock held, or a refresh in flight could be overwritten.
    async fn install_persisted(&self, persisted: &PersistedToken) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let remaining = Duration::from_secs(persisted.expires_at_unix.saturating_sub(now));
        let mut cache = self.token_cache.lock().await;
        let client_id = self
            .config
            .client_id
            .clone()
            .or_else(|| persisted.client_id.clone())
            .or_else(|| cache.as_ref().and_then(|c| c.client_id.clone()));
        *cache = Some(TokenCache {
            access_token: persisted.access_token.clone(),
            refresh_token: persisted.refresh_token.clone(),
            client_id,
            expires_at: Instant::now() + remaining,
        });
    }

    /// Load the stored token into an empty cache; for `connect()`.
    ///
    /// A cache that already holds a token is newer than the store (every refresh is written
    /// through under the refresh lock), so a second backend sharing this manager keeps it.
    /// Returns the access token if it is still usable.
    pub async fn adopt_persisted(&self, backend_id: &str) -> Option<String> {
        let store = self.store.as_ref()?;
        let _guard = self.refresh_lock.lock().await;
        if let Some(cached) = self.token_cache.lock().await.as_ref() {
            if !cached.access_token.is_empty() {
                return None;
            }
        }
        let persisted = token_store::load_token(store, backend_id).await?;
        if !persisted.is_valid() && persisted.refresh_token().is_none() {
            return None;
        }
        self.install_persisted(&persisted).await;
        persisted.is_valid().then_some(persisted.access_token)
    }

    /// Store a dynamically registered client_id for refresh support.
    pub async fn set_dynamic_client_id(&self, client_id: &str) {
        let mut cache = self.token_cache.lock().await;
        if let Some(ref mut c) = *cache {
            c.client_id = Some(client_id.to_string());
        } else {
            *cache = Some(TokenCache {
                access_token: String::new(),
                refresh_token: None,
                client_id: Some(client_id.to_string()),
                expires_at: Instant::now(),
            });
        }
    }

    /// Test helper: the refresh token currently cached.
    #[cfg(test)]
    pub fn current_refresh_token(&self) -> Option<String> {
        self.token_cache.try_lock().ok()?.as_ref()?.refresh_token.clone()
    }

    /// Return the current client_id (from config or dynamic registration).
    pub async fn current_client_id(&self) -> Option<String> {
        if let Some(id) = self.config.client_id.clone() {
            return Some(id);
        }
        self.token_cache.lock().await.as_ref()?.client_id.clone()
    }

    /// Get a valid access token.
    ///
    /// If the URL is an RFC 9728 resource metadata URL (contains
    /// "oauth-protected-resource"), we fetch it first to discover the
    /// authorization server, then fetch RFC 8414 auth server metadata.
    ///
    /// If the URL is already an RFC 8414 auth server URL (contains
    /// "oauth-authorization-server"), we fetch it directly.
    pub async fn discover(
        &self,
        discovery_url: &str,
        backend_id: &str,
    ) -> Result<DiscoveredOAuth2, BackendError> {
        let auth_server_url = if discovery_url.contains("oauth-protected-resource") {
            // Step 1: fetch RFC 9728 resource metadata
            tracing::info!(%backend_id, %discovery_url, "fetching OAuth2 resource metadata");

            let resource_metadata: ResourceMetadata = self
                .client
                .get(discovery_url)
                .send()
                .await
                .map_err(|e| BackendError::new(
                    BackendErrorKind::Auth,
                    format!("failed to fetch resource metadata: {e}"),
                ))?
                .json()
                .await
                .map_err(|e| BackendError::new(
                    BackendErrorKind::Auth,
                    format!("failed to parse resource metadata: {e}"),
                ))?;

            tracing::info!(
                %backend_id,
                resource = %resource_metadata.resource,
                "resource metadata fetched"
            );

            // Step 2: determine authorization server URL
            resource_metadata
                .authorization_servers
                .as_ref()
                .and_then(|servers| servers.first())
                .map(|url| format!("{url}/.well-known/oauth-authorization-server"))
                .ok_or_else(|| BackendError::new(
                    BackendErrorKind::Auth,
                    "resource metadata has no authorization_servers",
                ))?
        } else {
            // Already an RFC 8414 auth server URL (standard well-known fallback)
            discovery_url.to_string()
        };

        // Step 3: fetch RFC 8414 authorization server metadata
        tracing::info!(%backend_id, %auth_server_url, "fetching authorization server metadata");

        let auth_server_metadata: AuthServerMetadata = self
            .client
            .get(&auth_server_url)
            .send()
            .await
            .map_err(|e| BackendError::new(
                BackendErrorKind::Auth,
                format!("failed to fetch auth server metadata: {e}"),
            ))?
            .json()
            .await
            .map_err(|e| BackendError::new(
                BackendErrorKind::Auth,
                format!("failed to parse auth server metadata: {e}"),
            ))?;

        tracing::info!(
            %backend_id,
            issuer = %auth_server_metadata.issuer,
            token_endpoint = %auth_server_metadata.token_endpoint,
            grants = ?auth_server_metadata.grant_types_supported,
            "authorization server metadata fetched"
        );

        let discovered = DiscoveredOAuth2 {
            resource_metadata: ResourceMetadata {
                resource: String::new(),
                authorization_servers: None,
                scopes_supported: auth_server_metadata.scopes_supported.clone(),
                bearer_methods_supported: None,
                resource_name: None,
            },
            auth_server_metadata,
        };
        *self.discovered.lock().unwrap() = Some(discovered.clone());
        Ok(discovered)
    }

    /// Get a valid access token. Runs discovery, acquires token, caches it.
    /// Uses singleflight: only one concurrent refresh/re-auth per backend.
    pub async fn get_token(&self, backend_id: &str, daemon_mode: bool) -> Result<String, BackendError> {
        // Check cache first (fast path, no lock)
        {
            let cache = self.token_cache.lock().await;
            if let Some(cached) = cache.as_ref() {
                if cached.expires_at > Instant::now() + Duration::from_secs(30) {
                    tracing::debug!(%backend_id, "using cached OAuth2 token");
                    return Ok(cached.access_token.clone());
                }

                // Try refresh if we have a refresh token
                if cached.refresh_token.is_some() {
                    drop(cache);
                    let _guard = self.refresh_lock.lock().await;
                    // Re-read after the lock: whoever held it may have refreshed and rotated the token.
                    let refresh_token = {
                        let cache = self.token_cache.lock().await;
                        match cache.as_ref() {
                            Some(c) if c.expires_at > Instant::now() + Duration::from_secs(30) => {
                                return Ok(c.access_token.clone());
                            }
                            Some(c) => c.refresh_token.clone(),
                            None => None,
                        }
                    };

                    if let Some(refresh_token) = refresh_token {
                        tracing::debug!(%backend_id, "attempting token refresh");
                        match self.do_refresh(&refresh_token, backend_id).await {
                            Ok(new_token) => return Ok(new_token),
                            Err(failure) => {
                                if failure.rejected {
                                    if let Some(token) =
                                        self.retry_with_stored(&refresh_token, backend_id).await
                                    {
                                        return Ok(token);
                                    }
                                }
                                let e = failure.error;
                                tracing::warn!(%e, "token refresh failed");
                                if daemon_mode {
                                    return Err(BackendError::new(
                                        BackendErrorKind::Auth,
                                        format!("token refresh failed (daemon mode): {e}"),
                                    ));
                                }
                                // Non-daemon: fall through to interactive re-auth
                            }
                        }
                    }
                } else if daemon_mode {
                    // No refresh token, token expired, in daemon — can't do anything
                    return Err(BackendError::new(
                        BackendErrorKind::Auth,
                        "token expired and no refresh token available (daemon mode — run 'auth' to re-authenticate)",
                    ));
                }
            }
        }

        // Need a new token — singleflight the full acquisition
        let _guard = self.refresh_lock.lock().await;
        // Re-check cache (another task may have completed)
        {
            let cache = self.token_cache.lock().await;
            if let Some(cached) = cache.as_ref() {
                if cached.expires_at > Instant::now() + Duration::from_secs(30) {
                    return Ok(cached.access_token.clone());
                }
            }
        }

        let token_endpoint = self.resolve_token_endpoint()?;
        let grant_type = self.resolve_grant_type()?;

        tracing::info!(%backend_id, %grant_type, %token_endpoint, "acquiring OAuth2 token");

        match grant_type.as_str() {
            "client_credentials" => {
                self.do_client_credentials(&token_endpoint, backend_id).await
            }
            "authorization_code" => {
                if daemon_mode {
                    // Shouldn't reach here — refresh path above handles daemon
                    return Err(BackendError::new(
                        BackendErrorKind::Auth,
                        "interactive authorization_code grant blocked in daemon mode",
                    ));
                }
                self.do_authorization_code(&token_endpoint, backend_id).await
            }
            "urn:ietf:params:oauth:grant-type:jwt-bearer" => {
                Err(BackendError::new(
                    BackendErrorKind::Auth,
                    "JWT bearer grant is not yet supported by headless-mcp",
                ))
            }
            other => Err(BackendError::new(
                BackendErrorKind::Auth,
                format!("unsupported OAuth2 grant type: {other}"),
            )),
        }
    }

    /// After a rejected refresh, adopt a token another writer stored since we loaded ours
    /// (e.g. `headless-mcp auth` run in the container), and use it once. Needs the refresh lock.
    async fn retry_with_stored(&self, rejected: &str, backend_id: &str) -> Option<String> {
        let stored = token_store::load_token(self.store.as_ref()?, backend_id).await?;
        if stored.refresh_token() == Some(rejected) {
            return None;
        }
        tracing::info!(%backend_id, "refresh rejected; adopting the token another writer stored");
        self.install_persisted(&stored).await;
        if stored.is_valid() {
            return Some(stored.access_token);
        }
        let refresh_token = stored.refresh_token.as_deref()?;
        self.do_refresh(refresh_token, backend_id).await.ok()
    }

    fn resolve_token_endpoint(&self) -> Result<String, BackendError> {
        if let Some(ref endpoint) = self.config.token_endpoint {
            if !endpoint.is_empty() {
                return Ok(endpoint.clone());
            }
        }
        if let Some(ref disc) = *self.discovered.lock().unwrap() {
            return Ok(disc.auth_server_metadata.token_endpoint.clone());
        }
        Err(BackendError::new(
            BackendErrorKind::Auth,
            "no OAuth2 token endpoint configured or discovered",
        ))
    }

    fn resolve_grant_type(&self) -> Result<String, BackendError> {
        if !self.config.grant_type.is_empty()
            && self.config.grant_type != "client_credentials"
        {
            return Ok(self.config.grant_type.clone());
        }
        Ok("client_credentials".to_string())
    }

    /// Dynamically register a client at the registration endpoint (RFC 7591).
    async fn register_client(&self, backend_id: &str) -> Result<(String, Option<String>), BackendError> {
        let registration_endpoint = {
            let discovered = self.discovered.lock().unwrap();
            discovered
                .as_ref()
                .and_then(|d| d.auth_server_metadata.registration_endpoint.clone())
        };

        let registration_endpoint = match registration_endpoint {
            Some(url) => url,
            None => return Ok((String::new(), None)),
        };

        tracing::info!(%backend_id, %registration_endpoint, "registering OAuth2 client");

        let redirect_uri = format!("http://localhost:{}/callback", self.config.callback_port);
        let body = serde_json::json!({
            "client_name": "headless-mcp",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none"
        });

        let response = self
            .client
            .post(&registration_endpoint)
            .json(&body)
            .send()
            .await
            .map_err(|e| BackendError::new(
                BackendErrorKind::Auth,
                format!("dynamic client registration failed: {e}"),
            ))?;

        let status = response.status();
        let reg: serde_json::Value = response.json().await.map_err(|e| {
            BackendError::new(
                BackendErrorKind::Auth,
                format!("failed to parse registration response: {e}"),
            )
        })?;

        if !status.is_success() {
            return Err(BackendError::new(
                BackendErrorKind::Auth,
                format!("registration failed ({status}): {reg}"),
            ));
        }

        let client_id = reg
            .get("client_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| BackendError::new(
                BackendErrorKind::Auth,
                "registration response missing client_id",
            ))?;

        let client_secret = reg.get("client_secret").and_then(|v| v.as_str()).map(|s| s.to_string());

        tracing::info!(%backend_id, %client_id, "OAuth2 client registered");
        Ok((client_id.to_string(), client_secret))
    }

    async fn do_client_credentials(
        &self,
        token_endpoint: &str,
        backend_id: &str,
    ) -> Result<String, BackendError> {
        let (client_id, client_secret) = if let (Some(cid), Some(cs)) = (&self.config.client_id, &self.config.client_secret) {
            (cid.clone(), cs.clone())
        } else if let Some(ref cid) = self.config.client_id {
            // client_id but no secret — try without secret (some providers allow "none" auth)
            (cid.clone(), String::new())
        } else {
            // Try dynamic registration
            let reg_endpoint = {
                let discovered = self.discovered.lock().unwrap();
                discovered.as_ref().and_then(|d| d.auth_server_metadata.registration_endpoint.clone())
            };
            if let Some(_ep) = reg_endpoint {
                let (cid, cs) = self.register_client(backend_id).await?;
                self.set_dynamic_client_id(&cid).await;
                (cid, cs.unwrap_or_default())
            } else {
                return Err(BackendError::new(
                    BackendErrorKind::Auth,
                    "OAuth2 client_id not configured and no registration endpoint",
                ));
            }
        };

        let scopes = self.config.scopes.as_deref().unwrap_or("mcp");

        tracing::debug!(%backend_id, %token_endpoint, %client_id, "running client_credentials grant");

        let response = self
            .client
            .post(token_endpoint)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", &*client_id),
                ("client_secret", &*client_secret),
                ("scope", scopes),
            ])
            .send()
            .await
            .map_err(|e| BackendError::new(
                BackendErrorKind::Auth,
                format!("OAuth2 token request failed: {e}"),
            ))?;

        let status = response.status();
        let body: serde_json::Value = response.json().await.map_err(|e| {
            BackendError::new(
                BackendErrorKind::Auth,
                format!("failed to parse token response: {e}"),
            )
        })?;

        if !status.is_success() {
            let error_desc = body
                .get("error_description")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(BackendError::new(
                BackendErrorKind::Auth,
                format!("token endpoint returned {status}: {error_desc}"),
            ));
        }

        self.cache_token_response(&body, backend_id).await
    }

    async fn do_authorization_code(
        &self,
        token_endpoint: &str,
        backend_id: &str,
    ) -> Result<String, BackendError> {
        // Clone the auth endpoint out of the lock scope before awaiting
        let auth_endpoint = {
            let discovered = self.discovered.lock().unwrap();
            discovered
                .as_ref()
                .and_then(|d| d.auth_server_metadata.authorization_endpoint.clone())
                .unwrap_or_else(|| token_endpoint.to_string())
        };

        let pkce_methods = {
            let discovered = self.discovered.lock().unwrap();
            discovered
                .as_ref()
                .and_then(|d| d.auth_server_metadata.code_challenge_methods_supported.clone())
                .unwrap_or_default()
        };

        // Try dynamic registration if no client_id configured
        let client_id = if let Some(cid) = &self.config.client_id {
            cid.clone()
        } else {
            let reg_endpoint = {
                let discovered = self.discovered.lock().unwrap();
                discovered
                    .as_ref()
                    .and_then(|d| d.auth_server_metadata.registration_endpoint.clone())
            };
            match reg_endpoint {
                Some(ep) => {
                    tracing::info!(%backend_id, %ep, "no client_id, attempting dynamic registration");
                    let cid = self.register_client(backend_id).await?.0;
                    self.set_dynamic_client_id(&cid).await;
                    cid
                }
                None => {
                    return Err(BackendError::new(
                        BackendErrorKind::Auth,
                        "OAuth2 client_id not configured and no registration endpoint discovered",
                    ));
                }
            }
        };

        // Generate PKCE code verifier and challenge
        let (code_verifier, code_challenge) = if pkce_methods.iter().any(|m| m == "S256") {
            generate_pkce_s256()
        } else {
            generate_pkce_plain()
        };

        let redirect_port = self.config.callback_port;
        let redirect_uri = format!("http://localhost:{redirect_port}/callback");

        // Use configured scopes, or fall back to discovered scopes from metadata
        let scopes = if let Some(ref s) = self.config.scopes {
            s.clone()
        } else {
            let discovered = self.discovered.lock().unwrap();
            discovered
                .as_ref()
                .and_then(|d| d.auth_server_metadata.scopes_supported.clone())
                .map(|s| s.join(" "))
                .unwrap_or_default()
        };

        let auth_url = build_auth_url(
            &auth_endpoint,
            &client_id,
            &redirect_uri,
            &code_challenge,
            &scopes,
            &self.config.auth_params,
        );

        tracing::info!(%backend_id, %auth_url, "opening browser for OAuth2 authorization");

        println!("\n═══ Opening browser for {backend_id} authorization ═══");
        println!("  URL: {auth_url}");

        let browser_opened = open::that(&auth_url).is_ok();

        // Step 2: Get the authorization code
        let code = if browser_opened {
            // Browser opened — use local callback server
            receive_callback(redirect_port).await?
        } else {
            // Headless server — fall back to manual input
            eprintln!("\n  Browser could not be opened (headless server?)");
            eprintln!("  1. Open the URL above on your local machine");
            eprintln!("  2. After authorizing, you'll be redirected to a URL like:");
            eprintln!("     http://localhost:{redirect_port}/callback?code=XXXX&state=");
            eprintln!("  3. Paste that full redirect URL below:");
            eprint!("  > ");

            let mut input = String::new();
            std::io::stdin().read_line(&mut input).map_err(|e| {
                BackendError::new(BackendErrorKind::Auth, format!("failed to read input: {e}"))
            })?;
            let input = input.trim();

            // Parse code from the pasted URL
            input
                .split('?')
                .nth(1)
                .and_then(|query| {
                    query.split('&').find_map(|param| {
                        let (k, v) = param.split_once('=')?;
                        if k == "code" { Some(percent_decode(v)) } else { None }
                    })
                })
                .ok_or_else(|| {
                    BackendError::new(
                        BackendErrorKind::Auth,
                        "could not parse authorization code from input",
                    )
                })?
        };

        // Step 3: Exchange code for token. A confidential client (Google: every
        // client) must send its secret here too (client_secret_post).
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("client_id", client_id.as_str()),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", code_verifier.as_str()),
        ];
        if let Some(secret) = self.config.client_secret.as_deref().filter(|s| !s.is_empty()) {
            form.push(("client_secret", secret));
        }
        let response = self
            .client
            .post(token_endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|e| BackendError::new(
                BackendErrorKind::Auth,
                format!("token request failed: {e}"),
            ))?;

        let status = response.status();
        let body: serde_json::Value = response.json().await.map_err(|e| {
            BackendError::new(
                BackendErrorKind::Auth,
                format!("failed to parse token response: {e}"),
            )
        })?;

        if !status.is_success() {
            let error_desc = body
                .get("error_description")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(BackendError::new(
                BackendErrorKind::Auth,
                format!("token endpoint returned {status}: {error_desc}"),
            ));
        }

        self.cache_token_response(&body, backend_id).await
    }

    async fn do_refresh(
        &self,
        refresh_token: &str,
        backend_id: &str,
    ) -> Result<String, RefreshFailure> {
        let token_endpoint = self.resolve_token_endpoint()?;
        let client_id = self.current_client_id().await.unwrap_or_default();
        let client_secret = self.config.client_secret.as_deref().unwrap_or("");

        tracing::debug!(%backend_id, "refreshing OAuth2 token");

        let response = self
            .client
            .post(&token_endpoint)
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("client_id", &*client_id),
                ("client_secret", client_secret),
            ])
            .send()
            .await
            .map_err(|e| BackendError::new(
                BackendErrorKind::Auth,
                format!("token refresh failed: {e}"),
            ))?;

        let status = response.status();
        let body: serde_json::Value = response.json().await.map_err(|e| {
            BackendError::new(
                BackendErrorKind::Auth,
                format!("failed to parse refresh response: {e}"),
            )
        })?;

        if !status.is_success() {
            let error_desc = body
                .get("error_description")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(RefreshFailure {
                error: BackendError::new(
                    BackendErrorKind::Auth,
                    format!("refresh failed ({status}): {error_desc}"),
                ),
                rejected: matches!(status.as_u16(), 400 | 401),
            });
        }

        Ok(self.cache_token_response(&body, backend_id).await?)
    }

    async fn cache_token_response(
        &self,
        body: &serde_json::Value,
        backend_id: &str,
    ) -> Result<String, BackendError> {
        let access_token = body
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                BackendError::new(BackendErrorKind::Auth, "response missing 'access_token'")
            })?;

        let expires_in = body
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600);
        let expires_at = Instant::now() + Duration::from_secs(expires_in);

        // One guard for the read and the write: the try_lock getters return None when another
        // backend sharing this manager is reading the cache, which would drop the refresh token.
        let mut cache = self.token_cache.lock().await;
        let previous = cache.as_ref();
        // RFC 6749 §6 makes refresh_token optional in a refresh response; when it is
        // absent the old one stays valid.
        let refresh_token = body
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| previous.and_then(|c| c.refresh_token.clone()));
        let client_id = self
            .config
            .client_id
            .clone()
            .or_else(|| previous.and_then(|c| c.client_id.clone()));

        *cache = Some(TokenCache {
            access_token: access_token.to_string(),
            refresh_token: refresh_token.clone(),
            client_id: client_id.clone(),
            expires_at,
        });
        drop(cache);

        // Written while the caller still holds the refresh lock, so no other caller can read the
        // retired refresh token from the store between our refresh and this write.
        if let Some(ref store) = self.store {
            token_store::save_token(
                store,
                backend_id,
                access_token,
                refresh_token.as_deref(),
                expires_in,
                client_id.as_deref(),
            )
            .await;
            tracing::debug!(%backend_id, "OAuth2 token persisted");
        }

        tracing::info!(%backend_id, expires_in, "OAuth2 token cached");
        Ok(access_token.to_string())
    }
}

/// Parse OAuth2 metadata URL from a WWW-Authenticate header.
/// Per MCP spec: `WWW-Authenticate: Bearer resource_metadata="<url>"`
pub fn parse_resource_metadata_url(header_value: &str) -> Option<String> {
    if !header_value.starts_with("Bearer ") {
        return None;
    }

    let rest = &header_value[7..]; // after "Bearer "
    rest.split(',')
        .find_map(|part| {
            let part = part.trim();
            if part.starts_with("resource_metadata=\"") {
                let url = &part[19..];
                url.strip_suffix('"').map(|s| s.to_string())
            } else {
                None
            }
        })
}

// ── PKCE utilities ──

fn generate_pkce_s256() -> (String, String) {
    use rand::RngCore;
    use sha2::{Digest, Sha256};

    let mut verifier_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut verifier_bytes);
    let verifier = base64_url_no_pad(&verifier_bytes);

    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let challenge = base64_url_no_pad(&hasher.finalize());

    (verifier, challenge)
}

fn generate_pkce_plain() -> (String, String) {
    use rand::RngCore;
    let mut verifier_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut verifier_bytes);
    let verifier = base64_url_no_pad(&verifier_bytes);
    (verifier.clone(), verifier)
}

fn base64_url_no_pad(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    URL_SAFE_NO_PAD.encode(bytes)
}

// ── Local callback server for authorization_code flow ──

use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

async fn receive_callback(port: u16) -> Result<String, BackendError> {
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let listener = TcpListener::bind(addr).await.map_err(|e| {
        BackendError::new(
            BackendErrorKind::Auth,
            format!("failed to bind callback server: {e}"),
        )
    })?;

    tracing::info!("waiting for OAuth2 callback on http://127.0.0.1:{port}/callback");

    // Accept one connection
    let (mut stream, peer) = listener.accept().await.map_err(|e| {
        BackendError::new(
            BackendErrorKind::Auth,
            format!("callback server accept failed: {e}"),
        )
    })?;

    let mut reader = BufReader::new(&mut stream);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).await.map_err(|e| {
        BackendError::new(BackendErrorKind::Auth, format!("read request failed: {e}"))
    })?;

    // Parse the code from the URL
    let code = request_line
        .split_whitespace()
        .nth(1)
        .and_then(|path| {
            path.split('?')
                .nth(1)
                .and_then(|query| {
                    query.split('&').find_map(|param| {
                        let (k, v) = param.split_once('=')?;
                        if k == "code" {
                            Some(percent_decode(v))
                        } else { None }
                    })
                })
        })
        .ok_or_else(|| {
            BackendError::new(BackendErrorKind::Auth, "no authorization code in callback")
        })?;

    // Send a response to the browser
    let response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
        <html><body><h1>Authorization Complete</h1><p>You can close this window.</p></body></html>";
    stream.write_all(response.as_bytes()).await.map_err(|e| {
        BackendError::new(BackendErrorKind::Auth, format!("write response failed: {e}"))
    })?;
    stream.shutdown().await.ok();

    tracing::info!("OAuth2 authorization code received");
    Ok(code)
}

/// Build the authorization URL. Every value is percent-encoded: scopes are
/// space-separated and Google's are URLs, so a raw value breaks the query.
/// `extra` adds provider-specific parameters (Google: access_type, prompt).
fn build_auth_url(
    auth_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    scopes: &str,
    extra: &std::collections::BTreeMap<String, String>,
) -> String {
    let mut params: Vec<(&str, &str)> = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code_challenge", code_challenge),
        ("code_challenge_method", "S256"),
    ];
    if !scopes.is_empty() {
        params.push(("scope", scopes));
    }
    for (k, v) in extra {
        params.push((k.as_str(), v.as_str()));
    }
    let query: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect();
    let sep = if auth_endpoint.contains('?') { '&' } else { '?' };
    format!("{auth_endpoint}{sep}{}", query.join("&"))
}

/// Percent-encode a query value: everything but RFC 3986 unreserved characters.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Simple percent-decoding for URL-encoded query parameters.
fn percent_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let h = chars.next().and_then(|c| c.to_digit(16));
            let l = chars.next().and_then(|c| c.to_digit(16));
            if let (Some(h), Some(l)) = (h, l) {
                out.push(char::from_u32((h << 4) | l).unwrap_or('?'));
            }
        } else if c == '+' {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Config for a backend that uses RFC 7591 dynamic registration: no client_id.
    fn dcr_config() -> OAuth2Config {
        OAuth2Config {
            token_endpoint: Some("https://example.test/token".into()),
            client_id: None,
            client_secret: None,
            scopes: None,
            grant_type: "authorization_code".into(),
            callback_port: 9798,
            auth_params: Default::default(),
        }
    }

    fn static_config() -> OAuth2Config {
        OAuth2Config { client_id: Some("static-cid".into()), ..dcr_config() }
    }

    /// The restart path: connect() restores the persisted dynamic client_id, then
    /// loads the persisted token. Loading the token must not wipe the client_id —
    /// a refresh token is only valid for the client it was issued to, so losing it
    /// made every refresh fail for Atlassian/Notion while Slack (static id) worked.
    #[tokio::test]
    async fn set_cached_token_keeps_the_dynamic_client_id() {
        let mgr = OAuth2TokenManager::new(dcr_config());

        mgr.set_dynamic_client_id("dyn-cid").await;
        mgr.set_cached_token("access-tok", Some("refresh-tok"));

        assert_eq!(mgr.current_client_id().await.as_deref(), Some("dyn-cid"));
        assert_eq!(mgr.current_refresh_token().as_deref(), Some("refresh-tok"));
    }

    /// A configured client_id still wins over anything cached.
    #[tokio::test]
    async fn config_client_id_takes_precedence() {
        let mgr = OAuth2TokenManager::new(static_config());

        mgr.set_dynamic_client_id("dyn-cid").await;
        mgr.set_cached_token("access-tok", Some("refresh-tok"));

        assert_eq!(mgr.current_client_id().await.as_deref(), Some("static-cid"));
    }

    /// With no dynamic registration and no config, there is simply no client_id.
    #[tokio::test]
    async fn no_client_id_anywhere_stays_none() {
        let mgr = OAuth2TokenManager::new(dcr_config());
        mgr.set_cached_token("access-tok", Some("refresh-tok"));
        assert_eq!(mgr.current_client_id().await, None);
    }

    /// RFC 6749 §6: refresh_token is optional in a refresh response; when omitted
    /// the previous one stays valid. Dropping it stranded the manager with no
    /// refresh token, which also skipped persistence on the caller's side.
    #[tokio::test]
    async fn refresh_response_without_a_refresh_token_keeps_the_old_one() {
        let mgr = OAuth2TokenManager::new(dcr_config());
        mgr.set_dynamic_client_id("dyn-cid").await;
        mgr.set_cached_token("old-access", Some("keep-me"));

        let body = serde_json::json!({ "access_token": "new-access", "expires_in": 3600 });
        let token = mgr.cache_token_response(&body, "test").await.unwrap();

        assert_eq!(token, "new-access");
        assert_eq!(mgr.current_refresh_token().as_deref(), Some("keep-me"));
        assert_eq!(mgr.current_client_id().await.as_deref(), Some("dyn-cid"));
    }

    /// A rotated refresh token in the response replaces the old one.
    #[tokio::test]
    async fn refresh_response_with_a_new_refresh_token_rotates_it() {
        let mgr = OAuth2TokenManager::new(dcr_config());
        mgr.set_cached_token("old-access", Some("old-refresh"));

        let body = serde_json::json!({
            "access_token": "new-access",
            "refresh_token": "new-refresh",
            "expires_in": 3600,
        });
        mgr.cache_token_response(&body, "test").await.unwrap();

        assert_eq!(mgr.current_refresh_token().as_deref(), Some("new-refresh"));
    }

    #[test]
    fn auth_url_encodes_scopes_and_adds_extra_params() {
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("access_type".to_string(), "offline".to_string());
        extra.insert("prompt".to_string(), "consent".to_string());
        let url = build_auth_url(
            "https://accounts.google.com/o/oauth2/v2/auth",
            "123.apps.googleusercontent.com",
            "http://localhost:9794/callback",
            "chal",
            "https://www.googleapis.com/auth/gmail.readonly openid",
            &extra,
        );
        assert_eq!(
            url,
            "https://accounts.google.com/o/oauth2/v2/auth?response_type=code\
             &client_id=123.apps.googleusercontent.com\
             &redirect_uri=http%3A%2F%2Flocalhost%3A9794%2Fcallback\
             &code_challenge=chal&code_challenge_method=S256\
             &scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly%20openid\
             &access_type=offline&prompt=consent"
        );
    }

    #[test]
    fn auth_url_without_scope_or_extra_keeps_the_old_shape() {
        let url = build_auth_url(
            "https://slack.com/oauth/v2_user/authorize",
            "1601185624273.8899143856786",
            "http://localhost:3118/callback",
            "chal",
            "",
            &Default::default(),
        );
        assert_eq!(
            url,
            "https://slack.com/oauth/v2_user/authorize?response_type=code\
             &client_id=1601185624273.8899143856786\
             &redirect_uri=http%3A%2F%2Flocalhost%3A3118%2Fcallback\
             &code_challenge=chal&code_challenge_method=S256"
        );
    }
}
