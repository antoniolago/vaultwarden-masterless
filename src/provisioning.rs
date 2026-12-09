//! Group-driven organisation provisioning.
//!
//! Given the IdP groups of an authenticated user, this module makes sure that
//! Vaultwarden ends up with:
//!
//!   * one organisation (configured once),
//!   * one group per configured group the user belongs to,
//!   * the collections those groups map to, with the configured permissions,
//!   * a confirmed membership whose `akey` is the organisation key wrapped for
//!     that user's public key.
//!
//! The `akey` is the part that cannot come from an HTTP API: Vaultwarden only
//! stores the organisation key encrypted to each member's public key, and the
//! confirmation normally happens in a logged-in org-admin client. Masterless
//! already holds the users' account keys, so it also keeps the organisation key
//! (sealed with the same wrapping secret) and performs that wrapping itself.
//!
//! Everything is idempotent and keyed by deterministic UUIDs, so a reconcile can
//! run after every sync.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::RngCore;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, RsaPublicKey};
use serde::Deserialize;
use sha2::Sha256;
use uuid::Uuid;

use crate::crypto::{encrypt_string_type2, looks_like_enc_string, VaultKeyManager};
use crate::db::Database;
use crate::errors::{AppError, AppResult};
use crate::vwdb::VwDb;

/// Owner / Admin / User membership types, as Vaultwarden stores them.
const ATYPE_OWNER: i64 = 0;
const ATYPE_USER: i64 = 2;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvisioningConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Vaultwarden's own database (`sqlite:///data/db.sqlite3` or `postgres://…`).
    pub database_url: String,
    pub organization: OrganizationConfig,
    /// Configured groups: the key is the IdP group name *and* the Vaultwarden
    /// group name that will be created.
    #[serde(default)]
    pub groups: BTreeMap<String, GroupSpec>,
    pub group_source: GroupSourceConfig,
    /// Remove memberships of configured groups the user no longer belongs to.
    #[serde(default)]
    pub prune: bool,
}

fn default_true() -> bool {
    true
}

/// A configuration value that may be a literal or `env:<NAME>`.
///
/// `PROVISIONING_CONFIG` is rendered into the chart's ConfigMap, so anything
/// secret in it (the Vaultwarden database URL, an IdP API key or client secret)
/// would be readable by anyone with `get configmap`. `env:` keeps the value in a
/// Secret and the document free of credentials; a missing variable resolves to
/// the empty string, which then fails the same way an empty literal would.
pub(crate) fn resolve_secret(value: &str) -> String {
    match value.strip_prefix("env:") {
        Some(name) => std::env::var(name).unwrap_or_default(),
        None => value.to_string(),
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationConfig {
    pub name: String,
    pub billing_email: String,
    /// This user is created as organisation owner (atype 0) instead of member.
    #[serde(default)]
    pub owner_email: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupSpec {
    /// collection name -> permission
    #[serde(default)]
    pub collections: BTreeMap<String, PermissionSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum PermissionSpec {
    Simple(String),
    #[serde(rename_all = "camelCase")]
    Detailed {
        access: String,
        #[serde(default)]
        hide_passwords: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permission {
    pub read_only: bool,
    pub hide_passwords: bool,
    pub manage: bool,
}

impl PermissionSpec {
    pub fn resolve(&self) -> AppResult<Permission> {
        let (access, hide) = match self {
            PermissionSpec::Simple(s) => (s.as_str(), false),
            PermissionSpec::Detailed { access, hide_passwords } => (access.as_str(), *hide_passwords),
        };
        let read_only = match access {
            "read" | "ro" | "readonly" => true,
            "write" | "rw" | "edit" => false,
            "manage" => false,
            other => {
                return Err(AppError::BadRequest(format!(
                    "unknown collection permission '{other}' (use read, write or manage)"
                )))
            }
        };
        Ok(Permission {
            read_only,
            hide_passwords: hide,
            manage: access == "manage",
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum GroupSourceConfig {
    /// Pocket ID: `GET {url}/api/users` with `X-API-KEY`; each user carries
    /// `userGroups[].name`.
    ///
    /// `rename_all` is what the documentation (and therefore every real
    /// configuration) uses; the snake_case aliases keep configurations written
    /// against the older field names parseable.
    #[serde(rename_all = "camelCase")]
    Pocketid {
        url: String,
        #[serde(alias = "api_key")]
        api_key: String,
    },
    /// `GET {url}?email=<email>` returning `{"groups":["a","b"]}` (or a bare array).
    #[serde(rename_all = "camelCase")]
    Http {
        url: String,
        #[serde(default)]
        header: Option<String>,
        #[serde(default, alias = "api_key")]
        api_key: Option<String>,
    },
    /// Keycloak: a realm service account (`client_credentials`) reading the
    /// Admin API — `users?email=` and then `users/{id}/groups`.
    #[serde(rename_all = "camelCase")]
    Keycloak {
        /// Base URL of the server, e.g. `https://id.example.com` (the realm is
        /// appended, so a `/realms/<realm>` suffix is also accepted).
        url: String,
        realm: String,
        #[serde(alias = "client_id")]
        client_id: String,
        #[serde(alias = "client_secret")]
        client_secret: String,
    },
    /// Fixed membership map, for tests and small deployments.
    Static { members: BTreeMap<String, Vec<String>> },
}

pub enum GroupSource {
    Pocketid { url: String, api_key: String },
    Http { url: String, header: String, api_key: String },
    Keycloak {
        url: String,
        realm: String,
        client_id: String,
        client_secret: String,
    },
    Static { members: BTreeMap<String, Vec<String>> },
}

impl GroupSource {
    pub fn from_config(cfg: &GroupSourceConfig) -> Self {
        match cfg {
            GroupSourceConfig::Pocketid { url, api_key } => GroupSource::Pocketid {
                url: url.trim_end_matches('/').to_string(),
                api_key: api_key.clone(),
            },
            GroupSourceConfig::Http { url, header, api_key } => GroupSource::Http {
                url: url.clone(),
                header: header.clone().unwrap_or_else(|| "Authorization".into()),
                api_key: api_key.clone().unwrap_or_default(),
            },
            GroupSourceConfig::Keycloak {
                url,
                realm,
                client_id,
                client_secret,
            } => GroupSource::Keycloak {
                // Accept both `https://id.example.com` and the full
                // `https://id.example.com/realms/<realm>` form, so the value can
                // be copy-pasted from the SSO configuration.
                url: url
                    .trim_end_matches('/')
                    .trim_end_matches(&format!("/realms/{realm}"))
                    .to_string(),
                realm: realm.clone(),
                client_id: client_id.clone(),
                client_secret: client_secret.clone(),
            },
            GroupSourceConfig::Static { members } => GroupSource::Static {
                members: members.clone(),
            },
        }
    }

    pub async fn groups_for(
        &self,
        http: &reqwest::Client,
        email: &str,
    ) -> AppResult<Vec<String>> {
        match self {
            GroupSource::Static { members } => Ok(members
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(email))
                .map(|(_, v)| v.clone())
                .unwrap_or_default()),
            GroupSource::Pocketid { url, api_key } => {
                let api_key = resolve_secret(api_key);
                let resp = http
                    .get(format!("{url}/api/users"))
                    .header("X-API-KEY", api_key)
                    .timeout(Duration::from_secs(10))
                    .send()
                    .await
                    .map_err(|e| AppError::InternalError(format!("Pocket ID request failed: {e}")))?;
                if !resp.status().is_success() {
                    return Err(AppError::InternalError(format!(
                        "Pocket ID /api/users returned {}",
                        resp.status()
                    )));
                }
                let body: serde_json::Value = resp
                    .json()
                    .await
                    .map_err(|e| AppError::InternalError(format!("Pocket ID JSON: {e}")))?;
                Ok(pocketid_groups(&body, email))
            }
            GroupSource::Http { url, header, api_key } => {
                let api_key = resolve_secret(api_key);
                let mut req = http.get(url).query(&[("email", email)]);
                if !api_key.is_empty() {
                    req = req.header(header.as_str(), api_key);
                }
                let resp = req
                    .timeout(Duration::from_secs(10))
                    .send()
                    .await
                    .map_err(|e| AppError::InternalError(format!("group source request failed: {e}")))?;
                if !resp.status().is_success() {
                    return Err(AppError::InternalError(format!(
                        "group source returned {}",
                        resp.status()
                    )));
                }
                let body: serde_json::Value = resp
                    .json()
                    .await
                    .map_err(|e| AppError::InternalError(format!("group source JSON: {e}")))?;
                Ok(groups_from_json(&body))
            }
            GroupSource::Keycloak {
                url,
                realm,
                client_id,
                client_secret,
            } => {
                let token: serde_json::Value = http
                    .post(format!(
                        "{url}/realms/{realm}/protocol/openid-connect/token"
                    ))
                    .form(&[
                        ("grant_type", "client_credentials"),
                        ("client_id", client_id.as_str()),
                        ("client_secret", resolve_secret(client_secret).as_str()),
                    ])
                    .timeout(Duration::from_secs(10))
                    .send()
                    .await
                    .map_err(|e| {
                        AppError::InternalError(format!("Keycloak token request failed: {e}"))
                    })?
                    .json()
                    .await
                    .map_err(|e| AppError::InternalError(format!("Keycloak token JSON: {e}")))?;

                let access_token = token
                    .get("access_token")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        AppError::InternalError(
                            "Keycloak token response carried no access_token".into(),
                        )
                    })?;

                let users_url = format!("{url}/admin/realms/{realm}/users");
                let users_resp = http
                    .get(&users_url)
                    .query(&[("email", email), ("exact", "true")])
                    .bearer_auth(access_token)
                    .timeout(Duration::from_secs(10))
                    .send()
                    .await
                    .map_err(|e| {
                        AppError::InternalError(format!("Keycloak user lookup failed: {e}"))
                    })?;
                if !users_resp.status().is_success() {
                    return Err(AppError::InternalError(format!(
                        "Keycloak user lookup returned {}",
                        users_resp.status()
                    )));
                }
                let users: serde_json::Value = users_resp.json().await.map_err(|e| {
                    AppError::InternalError(format!("Keycloak user lookup JSON: {e}"))
                })?;

                // No such user in the realm: an empty group set, not an error —
                // the person may simply not have been provisioned yet.
                let Some(user_id) = users
                    .as_array()
                    .and_then(|list| list.first())
                    .and_then(|user| user.get("id"))
                    .and_then(|id| id.as_str())
                else {
                    return Ok(Vec::new());
                };

                let groups_resp = http
                    .get(format!("{users_url}/{user_id}/groups"))
                    .bearer_auth(access_token)
                    .timeout(Duration::from_secs(10))
                    .send()
                    .await
                    .map_err(|e| {
                        AppError::InternalError(format!("Keycloak group lookup failed: {e}"))
                    })?;
                if !groups_resp.status().is_success() {
                    return Err(AppError::InternalError(format!(
                        "Keycloak group lookup returned {}",
                        groups_resp.status()
                    )));
                }
                let groups: serde_json::Value = groups_resp.json().await.map_err(|e| {
                    AppError::InternalError(format!("Keycloak group lookup JSON: {e}"))
                })?;

                Ok(keycloak_group_names(&groups))
            }
        }
    }
}

/// Extract the group names of one user from a Pocket ID `/api/users` payload.
fn pocketid_groups(body: &serde_json::Value, email: &str) -> Vec<String> {
    let users = body
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    for user in users {
        let user_email = user.get("email").and_then(|v| v.as_str()).unwrap_or_default();
        if !user_email.eq_ignore_ascii_case(email) {
            continue;
        }
        return user
            .get("userGroups")
            .and_then(|v| v.as_array())
            .map(|groups| {
                groups
                    .iter()
                    .filter_map(|g| {
                        g.get("name")
                            .and_then(|v| v.as_str())
                            .or_else(|| g.as_str())
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default();
    }
    Vec::new()
}

fn groups_from_json(body: &serde_json::Value) -> Vec<String> {
    let arr = body
        .get("groups")
        .and_then(|v| v.as_array())
        .or_else(|| body.as_array());
    arr.map(|groups| {
        groups
            .iter()
            .filter_map(|g| g.as_str().map(str::to_string))
            .collect()
    })
    .unwrap_or_default()
}

/// Group names from a Keycloak `users/{id}/groups` payload. Entries carry both
/// `name` (the leaf) and `path` (`/TI/Infra`); the leaf is what the mapping in
/// the configuration refers to, with the full path kept as a fallback for
/// groups whose name is empty.
fn keycloak_group_names(body: &serde_json::Value) -> Vec<String> {
    let arr = body
        .get("groups")
        .and_then(|v| v.as_array())
        .or_else(|| body.as_array());
    let mut out: Vec<String> = Vec::new();
    for entry in arr.into_iter().flatten() {
        let name = entry
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                entry
                    .get("path")
                    .and_then(|v| v.as_str())
                    .and_then(|path| path.rsplit('/').next())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .or_else(|| entry.as_str().map(str::to_string));
        if let Some(name) = name {
            if !out.iter().any(|existing| existing == &name) {
                out.push(name);
            }
        }
    }
    out
}

#[derive(Debug, Default, Clone)]
pub struct ReconcileOutcome {
    pub organization: String,
    pub groups: Vec<String>,
    pub collections: Vec<String>,
    /// User known to Vaultwarden but not yet holding a public key: membership is
    /// deferred to the next reconcile.
    pub deferred: bool,
    /// The IdP could not be asked who this user is. Nothing was written: an
    /// outage must never look like "this user left every group".
    pub group_source_failed: bool,
}

pub struct Provisioner {
    pub config: ProvisioningConfig,
    pub db: VwDb,
    store: Arc<Database>,
    crypto: Arc<VaultKeyManager>,
    http: reqwest::Client,
    lock: tokio::sync::Mutex<()>,
    last_run: std::sync::Mutex<std::collections::HashMap<String, Instant>>,
}

impl Provisioner {
    pub async fn new(
        config: ProvisioningConfig,
        store: Arc<Database>,
        crypto: Arc<VaultKeyManager>,
    ) -> AppResult<Self> {
        // Validate the mapping before the first request: a typo must fail at
        // startup, not on somebody's login.
        for (group, spec) in &config.groups {
            for (collection, perm) in &spec.collections {
                perm.resolve().map_err(|e| {
                    AppError::BadRequest(format!("group '{group}', collection '{collection}': {e}"))
                })?;
            }
        }
        if config.organization.name.trim().is_empty() {
            return Err(AppError::BadRequest("organization.name is empty".into()));
        }
        let db = VwDb::connect(&resolve_secret(&config.database_url)).await?;
        Ok(Self {
            config,
            db,
            store,
            crypto,
            http: reqwest::Client::builder()
                .build()
                .map_err(|e| AppError::InternalError(e.to_string()))?,
            lock: tokio::sync::Mutex::new(()),
            last_run: std::sync::Mutex::new(Default::default()),
        })
    }

    pub fn source(&self) -> GroupSource {
        GroupSource::from_config(&self.config.group_source)
    }

    pub fn organization_uuid(&self) -> String {
        stable_uuid("org", &self.config.organization.name)
    }

    /// Whether a reconcile for this user is due (cheap throttle for `/api/sync`).
    pub fn is_due(&self, email: &str, min_interval: Duration) -> bool {
        let map = match self.last_run.lock() {
            Ok(m) => m,
            Err(_) => return true,
        };
        match map.get(&email.to_lowercase()) {
            Some(at) => at.elapsed() >= min_interval,
            None => true,
        }
    }

    fn mark_run(&self, email: &str) {
        if let Ok(mut map) = self.last_run.lock() {
            map.insert(email.to_lowercase(), Instant::now());
        }
    }

    /// Reconcile from a Vaultwarden user id (what `/api/sync` gives us). The
    /// throttle key is the user id so a client that syncs in a loop cannot turn
    /// into a provisioning storm.
    pub async fn reconcile_for_user(
        &self,
        user_id: &str,
        email_hint: Option<&str>,
        min_interval: Duration,
    ) -> AppResult<Option<ReconcileOutcome>> {
        if !self.is_due(user_id, min_interval) {
            return Ok(None);
        }
        self.mark_run(user_id);
        let email = match email_hint.filter(|e| !e.is_empty()) {
            Some(email) => email.to_string(),
            None => match self.db.user_by_id(user_id).await? {
                Some(user) => user.email,
                None => {
                    tracing::debug!("provisioning: unknown user id {user_id}");
                    return Ok(None);
                }
            },
        };
        self.reconcile(&email).await.map(Some)
    }

    pub async fn reconcile(&self, email: &str) -> AppResult<ReconcileOutcome> {
        let _guard = self.lock.lock().await;
        self.mark_run(email);

        let org = self.organization_uuid();
        let org_cfg = &self.config.organization;
        self.db
            .ensure_org(&org, &org_cfg.name, &org_cfg.billing_email)
            .await?;

        let mut outcome = ReconcileOutcome {
            organization: org.clone(),
            ..Default::default()
        };

        let idp_groups = match self.source().groups_for(&self.http, email).await {
            Ok(groups) => groups,
            Err(e) => {
                // Never treat "the IdP did not answer" as "this user has no
                // groups": with `prune` on, that would strip every membership on
                // a transient 500 and lock the user out of their collections.
                tracing::warn!(
                    "provisioning: cannot read groups for {email}: {e} — leaving memberships untouched"
                );
                outcome.group_source_failed = true;
                return Ok(outcome);
            }
        };

        let mut selected: Vec<String> = self
            .config
            .groups
            .keys()
            .filter(|g| idp_groups.iter().any(|u| u.eq_ignore_ascii_case(g)))
            .cloned()
            .collect();
        selected.sort();

        let Some(user) = self.db.user_by_email(email).await? else {
            tracing::warn!("provisioning: {email} is not a Vaultwarden user yet — skipping");
            return Ok(outcome);
        };

        // A member without a public key cannot receive the organisation key.
        // That happens between account creation and the client's first key
        // upload; the next sync retries.
        let Some(public_key) = user.public_key.as_deref().filter(|k| !k.trim().is_empty()) else {
            tracing::info!(
                "provisioning: {} has no public key yet — deferring organisation membership",
                user.email
            );
            outcome.deferred = true;
            return Ok(outcome);
        };

        let org_key = self.org_key(&org)?;
        let akey = wrap_for_user(&org_key, public_key)?;
        let atype = if org_cfg
            .owner_email
            .as_deref()
            .is_some_and(|o| o.eq_ignore_ascii_case(email))
        {
            ATYPE_OWNER
        } else {
            ATYPE_USER
        };

        let membership = match self.db.membership(&org, &user.uuid).await? {
            Some(existing) => {
                // RSA-OAEP is randomised: re-wrapping yields a different string
                // for the same key every time, so the ciphertext cannot be
                // compared. Rewrite the row only when it is unusable, when the
                // role changed, or when the user's public key changed (a client
                // that regenerated its keys would otherwise keep an `akey` it
                // cannot decrypt).
                let fingerprint = membership_fingerprint(public_key);
                let stored = self.store.get_membership_fingerprint(&org, &user.uuid)?;
                let key_unusable = existing.akey.trim().is_empty() || !existing.akey.starts_with("3.");
                if key_unusable
                    || stored.as_deref() != Some(fingerprint.as_str())
                    || existing.status != 2
                    || existing.atype != atype
                {
                    self.db.update_membership(&existing.uuid, &akey, atype).await?;
                    self.store
                        .set_membership_fingerprint(&org, &user.uuid, &fingerprint)?;
                    tracing::info!(
                        "provisioning: rewrapped organisation key for {} ({AKEY_WRAP_VERSION})",
                        user.email
                    );
                }
                existing.uuid
            }
            None => {
                let uuid = stable_uuid("member", &format!("{org}/{email}"));
                self.db
                    .insert_membership(&uuid, &org, &user.uuid, &akey, atype)
                    .await?;
                self.store.set_membership_fingerprint(
                    &org,
                    &user.uuid,
                    &membership_fingerprint(public_key),
                )?;
                uuid
            }
        };

        let mut created_groups = Vec::new();
        let mut created_collections = HashSet::new();

        for group_name in &selected {
            let spec = &self.config.groups[group_name];
            let group_uuid = match self.db.group_by_external_id(&org, group_name).await? {
                Some(uuid) => uuid,
                None => {
                    let uuid = stable_uuid("group", &format!("{org}/{group_name}"));
                    self.db.insert_group(&uuid, &org, group_name, group_name).await?;
                    uuid
                }
            };
            if !self.db.group_has_member(&group_uuid, &membership).await? {
                self.db.add_group_member(&group_uuid, &membership).await?;
            }
            created_groups.push(group_name.clone());

            for (collection_name, perm) in &spec.collections {
                let perm = perm.resolve()?;
                // A collection name is vault data: clients decrypt it with the
                // organisation key. Stored as plain text it comes back as
                // "[error: cannot decrypt]" in every client.
                let sealed_name = encrypt_string_type2(collection_name, &org_key)?;
                let collection_uuid =
                    match self.db.collection_by_external_id(&org, collection_name).await? {
                        Some(uuid) => {
                            let stored = self.db.collection_name(&org, collection_name).await?;
                            if !stored.as_deref().is_some_and(looks_like_enc_string) {
                                self.db.update_collection_name(&uuid, &sealed_name).await?;
                                tracing::info!(
                                    "provisioning: resealed collection name for {collection_name}"
                                );
                            }
                            uuid
                        }
                        None => {
                            let uuid = stable_uuid("collection", &format!("{org}/{collection_name}"));
                            self.db
                                .insert_collection(&uuid, &org, &sealed_name, collection_name)
                                .await?;
                            uuid
                        }
                    };
                self.db
                    .upsert_collection_group(
                        &collection_uuid,
                        &group_uuid,
                        perm.read_only,
                        perm.hide_passwords,
                        perm.manage,
                    )
                    .await?;
                created_collections.insert(collection_name.clone());
            }
        }

        // Prune memberships of configured groups the user left. Collection
        // permissions stay: they belong to the group, not to the user.
        if self.config.prune {
            for group_name in self.config.groups.keys() {
                if selected.iter().any(|s| s == group_name) {
                    continue;
                }
                if let Some(group_uuid) = self.db.group_by_external_id(&org, group_name).await? {
                    self.db.remove_group_member(&group_uuid, &membership).await?;
                }
            }
        }

        let mut collections: Vec<String> = created_collections.into_iter().collect();
        collections.sort();
        outcome.groups = created_groups;
        outcome.collections = collections;
        tracing::info!(
            "provisioning: {email} → org {} groups {:?} collections {:?}",
            outcome.organization,
            outcome.groups,
            outcome.collections
        );
        Ok(outcome)
    }

    /// Plaintext organisation key, sealed at rest with the same wrapping secret
    /// used for user keys.
    fn org_key(&self, org: &str) -> AppResult<String> {
        if let Some(sealed) = self.store.get_org_key(org)? {
            return self.crypto.unseal_vault_key(&sealed);
        }
        let mut key = [0u8; 64]; // AES-256-CBC key + HMAC key, as Bitwarden expects
        rand::thread_rng().fill_bytes(&mut key);
        let plaintext = B64.encode(key);
        let sealed = self.crypto.seal_vault_key(&plaintext)?;
        self.store.insert_org_key(org, &sealed)?;
        tracing::info!("provisioning: generated organisation key for {org}");
        Ok(plaintext)
    }
}

/// Deterministic UUID (v5) so re-running a reconcile never duplicates rows.
pub fn stable_uuid(kind: &str, value: &str) -> String {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("vaultwarden-masterless/{kind}/{value}").as_bytes(),
    )
    .to_string()
}

/// Hex SHA-256 of the stored public key: tells "the same key" from "the client
/// regenerated its keys" without keeping the key itself.
pub fn public_key_fingerprint(public_key_b64: &str) -> String {
    use sha2::Digest as _;
    let digest = Sha256::digest(public_key_b64.trim().as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// How `wrap_for_user` seals the organisation key for a member.
///
/// It is part of the stored fingerprint on purpose: when the wrapping format
/// changes, every existing `akey` must be rewritten even though the member's
/// public key did not — otherwise clients keep a key they cannot decapsulate
/// and the vault fails to load. Bump this with any change to the sealed format.
const AKEY_WRAP_VERSION: &str = "v2";

fn membership_fingerprint(public_key: &str) -> String {
    format!("{AKEY_WRAP_VERSION}:{}", public_key_fingerprint(public_key))
}

/// Wrap the organisation key for a user's public key, in the format Bitwarden
/// clients parse: `3.<base64(RSA-OAEP-SHA256(key))>`.
///
/// The plaintext is the **raw key**, not its base64 text. Clients feed what they
/// decapsulate straight into `SymmetricCryptoKey::try_from`, which accepts 32 or
/// 64 bytes and nothing else — sealing the 88-byte base64 string of the key
/// decrypts fine in a server-side test and then fails on every client with
/// "The provided key is not the expected type" while the vault loads.
///
/// The stored public key is base64 of either a PEM (older clients) or a DER
/// SPKI structure (current SDK); both are accepted.
pub fn wrap_for_user(org_key_b64: &str, user_public_key_b64: &str) -> AppResult<String> {
    let org_key = B64
        .decode(org_key_b64.trim())
        .map_err(|e| AppError::CryptoError(format!("org key is not base64: {e}")))?;
    if org_key.len() != 32 && org_key.len() != 64 {
        return Err(AppError::CryptoError(format!(
            "org key must be 32 or 64 raw bytes, got {}",
            org_key.len()
        )));
    }

    let raw = B64
        .decode(user_public_key_b64.trim())
        .map_err(|e| AppError::CryptoError(format!("user public key is not base64: {e}")))?;
    let public_key = if raw.starts_with(b"-----BEGIN") {
        let pem = String::from_utf8(raw)
            .map_err(|e| AppError::CryptoError(format!("user public key PEM: {e}")))?;
        RsaPublicKey::from_public_key_pem(&pem)
    } else {
        RsaPublicKey::from_public_key_der(&raw)
    }
    .map_err(|e| AppError::CryptoError(format!("cannot parse user public key: {e}")))?;

    let encrypted = public_key
        .encrypt(
            &mut rand::thread_rng(),
            Oaep::new::<Sha256>(),
            &org_key,
        )
        .map_err(|e| AppError::CryptoError(format!("RSA-OAEP wrap failed: {e}")))?;
    Ok(format!("3.{}", B64.encode(encrypted)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_json() -> &'static str {
        r#"{
            "databaseUrl": "sqlite:///tmp/x.db",
            "organization": {"name": "Lag0", "billingEmail": "b@lag0", "ownerEmail": "boss@lag0"},
            "groups": {
                "admins": {"collections": {"infra": "manage", "apps": {"access": "read", "hidePasswords": true}}},
                "devs": {"collections": {"apps": "write"}}
            },
            "groupSource": {"kind": "static", "members": {"a@lag0": ["admins"]}},
            "prune": true
        }"#
    }

    #[test]
    fn parses_configuration_and_permissions() {
        let cfg: ProvisioningConfig = serde_json::from_str(cfg_json()).unwrap();
        assert_eq!(cfg.organization.name, "Lag0");
        assert_eq!(cfg.groups.len(), 2);
        let admin = &cfg.groups["admins"];
        assert_eq!(
            admin.collections["infra"].resolve().unwrap(),
            Permission { read_only: false, hide_passwords: false, manage: true }
        );
        assert_eq!(
            admin.collections["apps"].resolve().unwrap(),
            Permission { read_only: true, hide_passwords: true, manage: false }
        );
        assert_eq!(cfg.groups["devs"].collections["apps"].resolve().unwrap().read_only, false);
    }

    #[test]
    fn rejects_unknown_permission() {
        let spec = PermissionSpec::Simple("owner".into());
        assert!(spec.resolve().is_err());
    }

    #[test]
    fn parses_pocketid_users_payload() {
        let body = serde_json::json!({"data": [
            {"email": "A@lag0", "userGroups": [{"name": "admins"}, {"friendlyName": "x"}]},
            {"email": "b@lag0", "userGroups": [{"name": "devs"}]}
        ]});
        assert_eq!(pocketid_groups(&body, "a@lag0"), vec!["admins"]);
        assert_eq!(pocketid_groups(&body, "b@lag0"), vec!["devs"]);
        assert!(pocketid_groups(&body, "c@lag0").is_empty());
    }

    #[test]
    fn accepts_bare_array_group_payload() {
        assert_eq!(groups_from_json(&serde_json::json!(["a", "b"])), vec!["a", "b"]);
    }

    #[test]
    fn documented_group_source_fields_parse() {
        // exactly as written in docs/AUTO_SSO_AND_GROUP_PROVISIONING.md
        let cfg: GroupSourceConfig = serde_json::from_value(serde_json::json!({
            "kind": "pocketid",
            "url": "https://id.example.com",
            "apiKey": "k"
        }))
        .expect("documented pocketid form");
        match cfg {
            GroupSourceConfig::Pocketid { api_key, .. } => assert_eq!(api_key, "k"),
            _ => panic!("wrong variant"),
        }

        // the older snake_case spelling still parses
        let cfg: GroupSourceConfig = serde_json::from_value(serde_json::json!({
            "kind": "pocketid", "url": "https://id.example.com", "api_key": "k"
        }))
        .expect("snake_case form");
        assert!(matches!(cfg, GroupSourceConfig::Pocketid { .. }));
    }

    #[test]
    fn secrets_can_come_from_the_environment() {
        std::env::set_var("PROVISIONING_TEST_SECRET", "from-env");
        assert_eq!(resolve_secret("env:PROVISIONING_TEST_SECRET"), "from-env");
        assert_eq!(resolve_secret("literal"), "literal");
        // an unset variable is empty, not a panic
        assert_eq!(resolve_secret("env:PROVISIONING_TEST_MISSING"), "");
        std::env::remove_var("PROVISIONING_TEST_SECRET");
    }

    #[test]
    fn parses_keycloak_group_payload() {
        let body = serde_json::json!([
            {"id": "1", "name": "TI", "path": "/TI"},
            {"id": "2", "name": "Cadastro", "path": "/Departamentos/Cadastro"},
            {"id": "3", "name": "TI", "path": "/Outro/TI"},
            {"id": "4", "name": "", "path": "/Financeiro"},
            {"name": ""}
        ]);
        // leaf names, de-duplicated, with the path used when `name` is empty
        assert_eq!(
            keycloak_group_names(&body),
            vec!["TI", "Cadastro", "Financeiro"]
        );
        // and the `{"groups": [...]}` shape is accepted too
        assert_eq!(
            keycloak_group_names(&serde_json::json!({"groups": [{"name": "Imprensa"}]})),
            vec!["Imprensa"]
        );
        assert!(keycloak_group_names(&serde_json::json!([])).is_empty());
    }

    #[test]
    fn keycloak_source_accepts_both_url_forms() {
        for url in ["https://id.example.com", "https://id.example.com/"] {
            let cfg: GroupSourceConfig = serde_json::from_value(serde_json::json!({
                "kind": "keycloak",
                "url": url, "realm": "example",
                "clientId": "provisioning", "clientSecret": "x"
            }))
            .expect("keycloak config");
            match GroupSource::from_config(&cfg) {
                GroupSource::Keycloak { url, realm, .. } => {
                    assert_eq!(url, "https://id.example.com");
                    assert_eq!(realm, "example");
                }
                _ => panic!("wrong variant"),
            }
        }

        // a value copy-pasted from the SSO configuration also works
        let cfg: GroupSourceConfig = serde_json::from_value(serde_json::json!({
            "kind": "keycloak",
            "url": "https://id.example.com/realms/example",
            "realm": "example",
            "clientId": "provisioning", "clientSecret": "x"
        }))
        .expect("keycloak config with realm path");
        match GroupSource::from_config(&cfg) {
            GroupSource::Keycloak { url, .. } => assert_eq!(url, "https://id.example.com"),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn uuid_is_stable_and_distinct() {
        assert_eq!(stable_uuid("org", "Lag0"), stable_uuid("org", "Lag0"));
        assert_ne!(stable_uuid("org", "Lag0"), stable_uuid("org", "lag0"));
    }
}
