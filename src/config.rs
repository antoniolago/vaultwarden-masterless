use std::env;

#[derive(Debug, Clone)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub vaultwarden_url: String,
    pub vaultwarden_rsa_public_key_file: String,
    pub database_path: String,
    pub rsa_private_key_file: String,
    pub rsa_public_key_file: String,
    pub log_level: String,
    /// Enable reverse proxy mode (clients connect here, requests forwarded to VW)
    pub proxy_enabled: bool,
    /// The externally-reachable URL of /user-keys (injected into VW responses)
    pub user_keys_url: String,
    /// Hours between automatic wrapping-secret rotations (0 = disabled)
    pub rotation_interval_hours: u64,
    /// The external DOMAIN of Vaultwarden (used for JWT issuer validation)
    pub domain: Option<String>,
    /// TLS certificate file (optional, for HTTPS support)
    pub tls_cert_file: Option<String>,
    /// TLS private key file (optional, for HTTPS support)
    pub tls_key_file: Option<String>,
    /// Display name for the synthetic organization injected when the user has no orgs
    pub synthetic_org_name: String,
    /// Identifier for the synthetic organization (used by the client in API calls)
    pub synthetic_org_identifier: String,
    /// Build SHA injected at compile time (optional)
    pub build_sha: String,
    /// Tested Vaultwarden version for compatibility reporting
    pub compat_vw_version: String,
    /// Tested Keycloak version for compatibility reporting
    pub compat_kc_version: String,
    /// Tested Bitwarden client versions (JSON string, optional)
    pub compat_clients: String,
    /// Date of last compatibility test (ISO 8601)
    pub compat_last_tested: String,
    /// URL of the compatibility matrix published for this build
    pub compat_status_url: String,
    /// Redirect the web vault entry point straight into SSO.
    /// Allow `POST /user-keys` to replace a key that the account already has in
    /// Vaultwarden. Off by default: that key encrypts every existing item, so
    /// replacing it by accident turns the whole vault unreadable.
    pub allow_key_replacement: bool,
    pub auto_sso_enabled: bool,
    /// Value sent as `identifier` — free-form; it becomes part of the SSO state.
    pub auto_sso_identifier: String,
    /// Tell the web vault which account it is logging in, so it can find the
    /// "remember this device" token it already has. Without it an SSO login never
    /// sends the token and asks for the second factor every time (upstream issue
    /// dani-garcia/vaultwarden#7416). See `src/remember_hint.rs`.
    pub sso_email_hint: bool,
    /// Vaultwarden's own database, for the remember hint's account lookup. Falls
    /// back to `PROVISIONING_CONFIG.databaseUrl`: same database, and a deployment
    /// that already provisions should not have to configure it twice.
    pub vw_database_url: Option<String>,
    /// Group-driven organisation/collection provisioning (JSON config).
    pub provisioning: Option<crate::provisioning::ProvisioningConfig>,
    /// Hard cap on a buffered request body in bytes (default 16 MiB). Token and
    /// key-enrollment endpoints are capped at 1 MiB separately.
    pub max_request_body_bytes: usize,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let mut config = Config {
            host: env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_string()),
            port: env::var("PORT")
                .unwrap_or_else(|_| "8484".to_string())
                .parse()
                .unwrap_or(8484),
            vaultwarden_url: env::var("VAULTWARDEN_URL")
                .map_err(|_| anyhow::anyhow!("VAULTWARDEN_URL is required"))?,
            vaultwarden_rsa_public_key_file: env::var("VAULTWARDEN_RSA_PUBLIC_KEY_FILE")
                .map_err(|_| anyhow::anyhow!("VAULTWARDEN_RSA_PUBLIC_KEY_FILE is required"))?,
            database_path: env::var("DATABASE_PATH")
                .unwrap_or_else(|_| "./data/masterless.sqlite".to_string()),
            rsa_private_key_file: env::var("RSA_PRIVATE_KEY_FILE")
                .unwrap_or_else(|_| "./data/rsa_private.pem".to_string()),
            rsa_public_key_file: env::var("RSA_PUBLIC_KEY_FILE")
                .unwrap_or_else(|_| "./data/rsa_public.pem".to_string()),
            log_level: env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_string()),
            proxy_enabled: env::var("PROXY_ENABLED")
                .unwrap_or_else(|_| "true".to_string())
                .parse()
                .unwrap_or(true),
            user_keys_url: env::var("USER_KEYS_URL")
                .unwrap_or_else(|_| String::new()),
            rotation_interval_hours: env::var("ROTATION_INTERVAL_HOURS")
                .unwrap_or_else(|_| "0".to_string())
                .parse()
                .unwrap_or(0),
            domain: env::var("DOMAIN").ok(),
            tls_cert_file: env::var("TLS_CERT_FILE").ok(),
            tls_key_file: env::var("TLS_KEY_FILE").ok(),
            synthetic_org_name: env::var("SYNTHETIC_ORG_NAME")
                .unwrap_or_else(|_| "Vaultwarden Masterless".to_string()),
            synthetic_org_identifier: env::var("SYNTHETIC_ORG_IDENTIFIER")
                .unwrap_or_else(|_| "vaultwarden-masterless".to_string()),
            build_sha: env::var("BUILD_SHA").unwrap_or_else(|_| String::new()),
            compat_vw_version: env::var("COMPAT_VW_VERSION").unwrap_or_else(|_| "1.37.5".to_string()),
            compat_kc_version: env::var("COMPAT_KC_VERSION").unwrap_or_else(|_| "26.3.4".to_string()),
            compat_clients: env::var("COMPAT_CLIENTS").unwrap_or_else(|_| r#"{"web":"2024.x - 2026.x","desktop":"2024.x - 2026.x","browser_extension":"2024.x - 2026.x","mobile":"untested"}"#.to_string()),
            compat_last_tested: env::var("COMPAT_LAST_TESTED").unwrap_or_else(|_| "2026-12-03".to_string()),
            compat_status_url: env::var("COMPAT_STATUS_URL").unwrap_or_else(|_| "https://git.lag0.com.br/antoniolago/vaultwarden-masterless/blob/main/COMPATIBILITY.md".to_string()),
            allow_key_replacement: env::var("ALLOW_KEY_REPLACEMENT")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            auto_sso_enabled: env::var("AUTO_SSO_ENABLED")
                .unwrap_or_else(|_| "false".to_string())
                .parse()
                .unwrap_or(false),
            auto_sso_identifier: env::var("AUTO_SSO_IDENTIFIER")
                .unwrap_or_else(|_| "vaultwarden".to_string()),
            vw_database_url: match env::var("VW_DATABASE_URL") {
                Ok(raw) if !raw.trim().is_empty() => Some(raw.trim().to_string()),
                _ => None,
            },
            sso_email_hint: match env::var("SSO_EMAIL_HINT") {
                Ok(raw) => matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                ),
                // On by default: without the hint the web vault never looks up
                // its own remember token on an SSO login. The endpoint needs the
                // Vaultwarden database (VW_DATABASE_URL / PROVISIONING_CONFIG) and
                // simply answers 404 without it.
                Err(_) => true,
            },
            max_request_body_bytes: env::var("MAX_REQUEST_BODY_BYTES")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|v| *v > 0)
                .unwrap_or(16 * 1024 * 1024),
            provisioning: match env::var("PROVISIONING_CONFIG") {
                Ok(raw) if !raw.trim().is_empty() => Some(
                    serde_json::from_str(&raw)
                        .map_err(|e| anyhow::anyhow!("PROVISIONING_CONFIG is not valid JSON: {e}"))?,
                ),
                _ => None,
            },
        };

        // One database, one place to configure it: a deployment that already
        // gave PROVISIONING_CONFIG a URL should not have to repeat it for the
        // remember hint.
        if config.vw_database_url.is_none() {
            config.vw_database_url = config
                .provisioning
                .as_ref()
                .map(|p| crate::provisioning::resolve_secret(&p.database_url))
                .filter(|url| !url.trim().is_empty());
        }

        Ok(config)
    }
}
