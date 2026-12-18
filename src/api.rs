use actix_web::{web, HttpRequest, HttpResponse};
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

use crate::auth;
use crate::config::Config;
use crate::crypto::VaultKeyManager;
use crate::db::Database;
use crate::errors::{AppError, AppResult};
use crate::models::{KeyEnrollPayload, KeyRetrievalPayload};

/// How long a captured SSO state→binding-cookie pair is kept, and how many
/// entries the map may hold before the oldest entry is evicted. The map used to
/// grow forever (one entry per `/identity/connect/authorize`).
pub const SSO_COOKIE_TTL: Duration = Duration::from_secs(600);
pub const SSO_COOKIE_MAX_ENTRIES: usize = 10_000;

/// Bounded, expiring map from OAuth `state` to Vaultwarden's `VW_SSO_BINDING`
/// cookie value (Istio strips Cookie on the HTTPS→HTTP hop).
#[derive(Default)]
pub struct SsoCookieStore {
    entries: HashMap<String, (String, Instant)>,
}

impl SsoCookieStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn evict_expired(&mut self, now: Instant) {
        self.entries
            .retain(|_, (_, inserted)| now.duration_since(*inserted) <= SSO_COOKIE_TTL);
    }

    pub fn insert(&mut self, state: String, cookie: String) {
        self.insert_at(state, cookie, Instant::now());
    }

    pub fn insert_at(&mut self, state: String, cookie: String, now: Instant) {
        self.evict_expired(now);
        if self.entries.len() >= SSO_COOKIE_MAX_ENTRIES {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, inserted))| *inserted)
                .map(|(key, _)| key.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(state, (cookie, now));
    }

    pub fn get(&mut self, state: &str) -> Option<String> {
        self.get_at(state, Instant::now())
    }

    pub fn get_at(&mut self, state: &str, now: Instant) -> Option<String> {
        self.evict_expired(now);
        self.entries.get(state).map(|(cookie, _)| cookie.clone())
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Shared application state passed to all handlers.
pub struct AppState {
    pub db: Arc<Database>,
    pub crypto: Arc<VaultKeyManager>,
    pub config: Arc<Config>,
    pub vw_decoding_key: jsonwebtoken::DecodingKey,
    pub http_client: reqwest::Client,
    /// Maps SSO state → VW_SSO_BINDING cookie value.
    /// Istio Gateway strips Cookie headers on HTTPS→HTTP, so we
    /// capture the cookie from authorize responses and inject it
    /// on oidc-signin callbacks.
    pub sso_cookies: Mutex<SsoCookieStore>,
    /// Vaultwarden version detected at runtime (refreshed in the background).
    /// `None` means we could not reach Vaultwarden.
    pub vw_version: Mutex<Option<String>>,
    /// Group-driven organisation/collection provisioning (optional).
    pub provisioning: Option<std::sync::Arc<crate::provisioning::Provisioner>>,
    /// Vaultwarden's database, when a URL is configured. Only the remember hint
    /// reads it, and only to answer with an account email.
    pub vw_db: Option<std::sync::Arc<crate::vwdb::VwDb>>,
}

// GET /alive — health check
pub async fn alive() -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({
        "alive": true,
        "now": Utc::now().to_rfc3339()
    }))
}

// GET /version — version info + compatibility matrix
pub async fn version(state: web::Data<AppState>) -> HttpResponse {
    use crate::models::{ClientVersions, CompatibilityInfo, VersionResponse};

    // Vaultwarden version detected at runtime (None when unreachable)
    let detected = state.vw_version.lock().await.clone();

    // Parse the compat_clients JSON (or use defaults on parse failure)
    let clients: ClientVersions = serde_json::from_str(&state.config.compat_clients)
        .unwrap_or_else(|_| ClientVersions {
            web: "untested".into(),
            desktop: "untested".into(),
            browser_extension: "untested".into(),
            mobile: "untested".into(),
        });

    let resp = VersionResponse {
        version: env!("CARGO_PKG_VERSION").into(),
        build: if state.config.build_sha.is_empty() {
            "dev".into()
        } else {
            state.config.build_sha.clone()
        },
        compatibility: CompatibilityInfo {
            vaultwarden: state.config.compat_vw_version.clone(),
            vaultwarden_detected: detected.clone(),
            status: crate::version_probe::status_for(
                detected.as_deref(),
                &state.config.compat_vw_version,
            )
            .to_string(),
            keycloak: state.config.compat_kc_version.clone(),
            clients,
            last_tested: state.config.compat_last_tested.clone(),
            status_url: state.config.compat_status_url.clone(),
        },
        alive: true,
    };

    HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .insert_header(("X-Vaultwarden-Masterless-Version", env!("CARGO_PKG_VERSION")))
        .json(resp)
}

// GET /user-keys — retrieve the user's decryption key
pub async fn get_user_key(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> AppResult<HttpResponse> {
    let user = auth::authenticate_active_request(
        &req,
        &state.vw_decoding_key,
        &state.config,
        state.vw_db.as_deref(),
    )
    .await?;

    let record = state
        .db
        .get_user_key(&user.user_id)?
        .ok_or_else(|| AppError::NotFound(format!("No key stored for user {}", user.user_id)))?;

    // Update last access timestamp
    let _ = state.db.touch_user_key_access(&user.user_id);

    let decrypted_key = state.crypto.unseal_vault_key(&record.encrypted_key)?;

    tracing::info!(
        "Key retrieved for user {} (device={}, client={})",
        user.user_id,
        user.device,
        user.client_id
    );

    Ok(HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store, no-cache, must-revalidate"))
        .insert_header(("Pragma", "no-cache"))
        .insert_header(("X-Content-Type-Options", "nosniff"))
        .json(KeyRetrievalPayload { key: decrypted_key }))
}

/// Whether a first enrollment would replace a key the account already has.
///
/// Kept separate from the HTTP calls so the rule can be tested without a
/// Vaultwarden: refusing is the safe default, replacing needs both the upstream
/// key and the explicit flag.
fn account_key_replacement_conflict(vault_has_key: bool, allow_replacement: bool) -> bool {
    vault_has_key && !allow_replacement
}

/// Whether Vaultwarden already stores a user key for this account.
///
/// Any failure is reported as "no key": an unreachable Vaultwarden must not lock
/// people out of their own vault on login.
async fn account_has_vault_key(state: &AppState, req: &HttpRequest) -> bool {
    let Some(auth) = req
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let url = format!(
        "{}/api/accounts/profile",
        state.config.vaultwarden_url.trim_end_matches('/')
    );
    let Ok(response) = state
        .http_client
        .get(&url)
        .header("Authorization", auth)
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await
    else {
        tracing::warn!("enrollment: could not ask Vaultwarden for the account key");
        return false;
    };
    if !response.status().is_success() {
        tracing::warn!(
            "enrollment: Vaultwarden profile returned {}",
            response.status()
        );
        return false;
    }
    let Ok(body) = response.json::<serde_json::Value>().await else {
        return false;
    };
    // `key` sits at the root of the profile; tolerate the wrapped shape too.
    let key = body
        .get("key")
        .or_else(|| body.get("profile").and_then(|p| p.get("key")));
    // `null` and "" both mean "no key yet" — an SSO account starts without one.
    key.and_then(|value| value.as_str())
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false)
}

// POST /user-keys — store the user's encryption key (idempotent enrollment)
//
// The Bitwarden web vault calls POST /user-keys for BOTH new and returning
// key-connector users. For returning users, the key already exists — return
// the stored key instead of rejecting with 409.
pub async fn post_user_key(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<KeyEnrollPayload>,
) -> AppResult<HttpResponse> {
    let user = auth::authenticate_active_request(
        &req,
        &state.vw_decoding_key,
        &state.config,
        state.vw_db.as_deref(),
    )
    .await?;

    if let Some(record) = state.db.get_user_key(&user.user_id)? {
        // The stored key is the one that encrypts everything this account has.
        // Returning it is the idempotent case; replacing it is only ever safe
        // when the arriving key is the same, or when someone asked for a
        // rotation — a client that re-enrolls on its own (a second client, a
        // login that generates a fresh key) would otherwise orphan the vault.
        let stored_key = state.crypto.unseal_vault_key(&record.encrypted_key)?;
        if stored_key != body.key {
            if !state.config.allow_key_replacement {
                tracing::error!(
                    "Key ENROLL REFUSED for user {}: a different key arrived for an account that \
                     already has one. The stored key encrypts its existing items, so replacing it \
                     would leave them unreadable. Rotate deliberately with \
                     ALLOW_KEY_REPLACEMENT=true.",
                    user.user_id
                );
                return Err(AppError::Conflict(format!(
                    "Account already has a key; enrolling a different one would make its existing \
                     items unreadable (user {})",
                    user.user_id
                )));
            }
            let encrypted = state.crypto.seal_vault_key(&body.key)?;
            state.db.update_user_key(&user.user_id, &encrypted)?;
            tracing::warn!(
                "Key ENROLL (REPLACEMENT allowed by ALLOW_KEY_REPLACEMENT) for user {} — key replaced",
                user.user_id
            );
            return Ok(HttpResponse::Ok()
                .insert_header(("Cache-Control", "no-store, no-cache, must-revalidate"))
                .insert_header(("Pragma", "no-cache"))
                .insert_header(("X-Content-Type-Options", "nosniff"))
                .json(KeyRetrievalPayload { key: body.key.clone() }));
        }
        tracing::info!("Key ENROLL (EXISTING) for user {} via POST /user-keys (idempotent)", user.user_id);
        return Ok(HttpResponse::Ok()
            .insert_header(("Cache-Control", "no-store, no-cache, must-revalidate"))
            .insert_header(("Pragma", "no-cache"))
            .insert_header(("X-Content-Type-Options", "nosniff"))
            .json(KeyRetrievalPayload { key: stored_key }));
    }

    // First enrollment in masterless. If Vaultwarden already holds a key for this
    // account, that key — not the one arriving here — is what encrypts the
    // existing items (it was created by a password login, before the connector
    // was in the path). Storing this one silently orphans everything the account
    // already saved, so it takes an explicit opt-in.
    let vault_has_key = account_has_vault_key(&state, &req).await;
    if account_key_replacement_conflict(vault_has_key, state.config.allow_key_replacement) {
        tracing::error!(
            "Key ENROLL REFUSED for user {}: Vaultwarden already stores a key for this account, \
             so the items it saved are encrypted with that key. Enrolling this one would leave \
             them unreadable. Rotate deliberately with ALLOW_KEY_REPLACEMENT=true.",
            user.user_id
        );
        return Err(AppError::Conflict(format!(
            "Account already has a key in Vaultwarden; enrolling a different one would make its \
             existing items unreadable (user {})",
            user.user_id
        )));
    }
    if vault_has_key {
        tracing::warn!(
            "Key ENROLL (REPLACEMENT allowed by ALLOW_KEY_REPLACEMENT) for user {}",
            user.user_id
        );
    }

    let encrypted = state.crypto.seal_vault_key(&body.key)?;
    state.db.insert_user_key(&user.user_id, &encrypted)?;

    tracing::info!("Key enrolled for user {}", user.user_id);

    Ok(HttpResponse::Ok().finish())
}

// PUT /user-keys — update the user's encryption key
pub async fn put_user_key(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<KeyEnrollPayload>,
) -> AppResult<HttpResponse> {
    let user = auth::authenticate_active_request(
        &req,
        &state.vw_decoding_key,
        &state.config,
        state.vw_db.as_deref(),
    )
    .await?;

    // Verify the user has an existing key
    let Some(record) = state.db.get_user_key(&user.user_id)? else {
        return Err(AppError::NotFound(format!(
            "No key found for user {}. Use POST to enroll.",
            user.user_id
        )));
    };
    let stored_key = state.crypto.unseal_vault_key(&record.encrypted_key)?;
    if stored_key == body.key {
        tracing::info!("Key PUT unchanged for user {}", user.user_id);
        return Ok(HttpResponse::Ok().finish());
    }
    if !state.config.allow_key_replacement {
        tracing::error!(
            "Key PUT REFUSED for user {}: replacing the stored key is disabled \
             (ALLOW_KEY_REPLACEMENT=false).",
            user.user_id
        );
        return Err(AppError::Conflict(format!(
            "Account already has a different key; replacing it requires \
             ALLOW_KEY_REPLACEMENT=true (user {})",
            user.user_id
        )));
    }

    let encrypted = state.crypto.seal_vault_key(&body.key)?;
    state.db.update_user_key(&user.user_id, &encrypted)?;

    tracing::warn!(
        "Key updated (REPLACEMENT allowed by ALLOW_KEY_REPLACEMENT) for user {}",
        user.user_id
    );

    Ok(HttpResponse::Ok().finish())
}

// DELETE /user-keys — remove the user's stored key
pub async fn delete_user_key(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> AppResult<HttpResponse> {
    let user = auth::authenticate_active_request(
        &req,
        &state.vw_decoding_key,
        &state.config,
        state.vw_db.as_deref(),
    )
    .await?;

    if !state.config.allow_key_replacement {
        tracing::error!(
            "Key DELETE REFUSED for user {}: deleting the stored key is disabled \
             (ALLOW_KEY_REPLACEMENT=false).",
            user.user_id
        );
        return Err(AppError::Conflict(
            "Deleting the stored vault key requires ALLOW_KEY_REPLACEMENT=true".to_string(),
        ));
    }

    let deleted = state.db.delete_user_key(&user.user_id)?;
    if !deleted {
        return Err(AppError::NotFound(format!("No key found for user {}", user.user_id)));
    }

    tracing::warn!(
        "Key deleted (REPLACEMENT allowed by ALLOW_KEY_REPLACEMENT) for user {}",
        user.user_id
    );

    Ok(HttpResponse::Ok().finish())
}

#[allow(dead_code)]
pub fn configure_routes(cfg: &mut web::ServiceConfig) {
    cfg.route("/alive", web::get().to(alive))
        .route("/version", web::get().to(version))
        .route("/user-keys", web::get().to(get_user_key))
        .route("/user-keys", web::post().to(post_user_key))
        .route("/user-keys", web::put().to(put_user_key))
        .route("/user-keys", web::delete().to(delete_user_key));
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_first_enrollment_never_replaces_an_existing_key_unless_allowed() {
        // Vaultwarden has no key for the account: normal first enrollment.
        assert!(!account_key_replacement_conflict(false, false));
        // The account already has a key (set by a password login): refuse.
        assert!(account_key_replacement_conflict(true, false));
        // ...unless the operator asked for a rotation.
        assert!(!account_key_replacement_conflict(true, true));
        assert!(!account_key_replacement_conflict(false, true));
    }

    #[test]
    fn sso_cookie_store_expires_and_evicts_by_size() {
        let t0 = Instant::now();
        let mut store = SsoCookieStore::new();
        store.insert_at("s1".into(), "c1".into(), t0);
        assert_eq!(store.get_at("s1", t0 + Duration::from_secs(1)).as_deref(), Some("c1"));
        // Past the TTL the entry is gone instead of living forever.
        assert!(store.get_at("s1", t0 + SSO_COOKIE_TTL + Duration::from_secs(1)).is_none());
        // Bound: inserting more than the cap never grows past the cap.
        for i in 0..(SSO_COOKIE_MAX_ENTRIES + 5) {
            store.insert_at(format!("k{i}"), "c".into(), t0 + Duration::from_millis(i as u64));
        }
        assert!(store.len() <= SSO_COOKIE_MAX_ENTRIES);
    }

}
