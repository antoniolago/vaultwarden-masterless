use actix_web::HttpRequest;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use uuid::Uuid;

use crate::config::Config;
use crate::errors::{AppError, AppResult};
use crate::models::AuthenticatedUser;

/// JWT claims from Vaultwarden's access tokens.
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct VaultwardenClaims {
    /// Subject — the user UUID
    sub: String,
    /// Email
    email: Option<String>,
    /// Authentication method — required: Vaultwarden's LoginJwtClaims always
    /// carries it, and a token without `amr` is not an access token we trust.
    amr: Vec<String>,
    /// Scope — required; the Key Connector API needs the `api` scope.
    scope: Vec<String>,
    /// Client that obtained the token (web, cli, desktop, …).
    client_id: String,
    /// Device UUID the token was issued to.
    device: String,
    /// User security stamp — Vaultwarden changes it on password/2FA/session
    /// revocation; checked against the DB when one is configured.
    sstamp: String,
    /// Not before — validated (future nbf is rejected).
    nbf: u64,
    /// Expiration
    exp: u64,
    /// Issuer
    iss: Option<String>,
    /// Vaultwarden's login tokens do not carry an audience; a token that does
    /// is not the access token this endpoint expects.
    aud: Option<serde_json::Value>,
}

/// Validates the Bearer token from the request against Vaultwarden's RSA public key.
pub fn extract_authenticated_user(
    req: &HttpRequest,
    vw_decoding_key: &DecodingKey,
    vw_url: &str,
    domain: Option<&str>,
) -> AppResult<AuthenticatedUser> {
    let auth_header = req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::AuthError("Missing Authorization header".to_string()))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| AppError::AuthError("Invalid Authorization header format".to_string()))?;

    let mut validation = Validation::new(Algorithm::RS256);
    // Vaultwarden issues its access tokens with the external DOMAIN as issuer
    // (`<domain>|login`). Accept the canonical DOMAIN when configured; only fall
    // back to the upstream URL when no public domain is known (dev/tests). Never
    // accept the internal service URL alongside a real DOMAIN.
    let issuer = match domain.map(str::trim).filter(|d| !d.is_empty()) {
        Some(d) => d.trim_end_matches('/').to_string(),
        None => vw_url.trim_end_matches('/').to_string(),
    };
    let issuers: Vec<String> = vec![issuer.clone(), format!("{issuer}|login")];
    let issuer_refs: Vec<&str> = issuers.iter().map(|s| s.as_str()).collect();
    validation.set_issuer(&issuer_refs);
    // Audience is rejected explicitly below (Vaultwarden login tokens have none).
    validation.validate_aud = false;
    validation.validate_nbf = true;

    let token_data = decode::<VaultwardenClaims>(token, vw_decoding_key, &validation)
        .map_err(|e| AppError::AuthError(format!("JWT validation failed: {e}")))?;

    let claims = token_data.claims;

    if claims.aud.is_some() {
        return Err(AppError::AuthError(
            "Unexpected audience claim on Vaultwarden access token".to_string(),
        ));
    }

    let valid_methods = ["Application", "external", "sso"];
    if claims.amr.is_empty() || !claims.amr.iter().any(|m| valid_methods.contains(&m.as_str())) {
        return Err(AppError::AuthError(format!(
            "Invalid auth method: {:?}. Requires SSO/external authentication.",
            claims.amr
        )));
    }

    if !claims.scope.iter().any(|s| s == "api") {
        return Err(AppError::AuthError(
            "Token lacks the api scope".to_string(),
        ));
    }

    if claims.client_id.trim().is_empty() || claims.device.trim().is_empty() {
        return Err(AppError::AuthError(
            "Token is missing client_id/device claims".to_string(),
        ));
    }

    let user_id = Uuid::parse_str(&claims.sub)
        .map_err(|e| AppError::AuthError(format!("Invalid user ID in token: {e}")))?;

    Ok(AuthenticatedUser {
        user_id,
        email: claims.email.unwrap_or_default(),
        device: claims.device,
        client_id: claims.client_id,
        sstamp: claims.sstamp,
    })
}

/// Load the Vaultwarden RSA public key for JWT verification.
pub fn load_vw_decoding_key(path: &str) -> AppResult<DecodingKey> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| AppError::InternalError(format!("Cannot read VW RSA public key at {path}: {e}")))?;

    DecodingKey::from_rsa_pem(pem.as_bytes())
        .map_err(|e| AppError::InternalError(format!("Invalid RSA public key PEM: {e}")))
}

/// Authenticate the incoming request by validating the Vaultwarden-issued JWT.
pub async fn authenticate_request(
    req: &HttpRequest,
    vw_decoding_key: &DecodingKey,
    config: &Config,
) -> AppResult<AuthenticatedUser> {
    extract_authenticated_user(req, vw_decoding_key, &config.vaultwarden_url, config.domain.as_deref())
}

/// Authenticate and, when Vaultwarden's database is configured, require that
/// the token still describes an active session: the `device` row must exist
/// for the user and `users.security_stamp` must equal the token's `sstamp`.
///
/// Vaultwarden already enforces this on its own API (`UserHeaders`); checking
/// it here closes the window where a revoked/logged-out device or a rotated
/// security stamp still fetched the vault key from `/user-keys` until the JWT
/// expired.
pub async fn authenticate_active_request(
    req: &HttpRequest,
    vw_decoding_key: &DecodingKey,
    config: &Config,
    vw_db: Option<&crate::vwdb::VwDb>,
) -> AppResult<AuthenticatedUser> {
    let user = authenticate_request(req, vw_decoding_key, config).await?;
    if let Some(db) = vw_db {
        let active = db
            .session_is_active(&user.user_id.to_string(), &user.device, &user.sstamp)
            .await?;
        if !active {
            tracing::warn!(
                "Session rejected for user {} (device {}, client {}): device revoked or security stamp changed",
                user.user_id,
                user.device,
                user.client_id
            );
            return Err(AppError::AuthError(
                "Vaultwarden session is no longer active".to_string(),
            ));
        }
    }
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use rsa::{RsaPrivateKey, RsaPublicKey};
    use serde::Serialize;

    #[derive(Serialize)]
    struct TestClaims {
        sub: String,
        email: String,
        amr: Vec<String>,
        scope: Vec<String>,
        client_id: String,
        device: String,
        sstamp: String,
        nbf: u64,
        exp: u64,
        iss: String,
    }

    fn valid_claims(user_id: &str, iss: &str) -> TestClaims {
        let now = chrono::Utc::now().timestamp();
        TestClaims {
            sub: user_id.to_string(),
            email: "test@example.com".to_string(),
            amr: vec!["Application".to_string()],
            scope: vec!["api".to_string(), "offline_access".to_string()],
            client_id: "web".to_string(),
            device: Uuid::new_v4().to_string(),
            sstamp: Uuid::new_v4().to_string(),
            nbf: now as u64,
            exp: (now + 3600) as u64,
            iss: iss.to_string(),
        }
    }

    fn generate_test_keys() -> (EncodingKey, DecodingKey) {
        let mut rng = rand::thread_rng();
        let private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let public_key = RsaPublicKey::from(&private_key);

        let private_pem = private_key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let public_pem = public_key.to_public_key_pem(LineEnding::LF).unwrap();

        let encoding = EncodingKey::from_rsa_pem(private_pem.as_bytes()).unwrap();
        let decoding = DecodingKey::from_rsa_pem(public_pem.as_bytes()).unwrap();

        (encoding, decoding)
    }

    fn make_token(encoding_key: &EncodingKey, claims: &TestClaims) -> String {
        let header = Header::new(Algorithm::RS256);
        encode(&header, claims, encoding_key).unwrap()
    }

    #[test]
    fn test_valid_jwt_extraction() {
        let (enc_key, dec_key) = generate_test_keys();
        let user_id = Uuid::new_v4();
        let claims = valid_claims(&user_id.to_string(), "https://vw.example.com|login");
        let token = make_token(&enc_key, &claims);

        let req = actix_web::test::TestRequest::default()
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_http_request();

        let result = extract_authenticated_user(&req, &dec_key, "https://vw.example.com", None);
        assert!(result.is_ok());
        let user = result.unwrap();
        assert_eq!(user.user_id, user_id);
        assert_eq!(user.email, "test@example.com");
    }

    #[test]
    fn test_missing_auth_header() {
        let (_, dec_key) = generate_test_keys();
        let req = actix_web::test::TestRequest::default().to_http_request();
        let result = extract_authenticated_user(&req, &dec_key, "https://vw.example.com", None);
        assert!(matches!(result, Err(AppError::AuthError(_))));
    }

    #[test]
    fn test_expired_token() {
        let (enc_key, dec_key) = generate_test_keys();
        let mut claims = valid_claims(&Uuid::new_v4().to_string(), "https://vw.example.com|login");
        claims.exp = 1000; // long expired
        let token = make_token(&enc_key, &claims);

        let req = actix_web::test::TestRequest::default()
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_http_request();

        let result = extract_authenticated_user(&req, &dec_key, "https://vw.example.com", None);
        assert!(matches!(result, Err(AppError::AuthError(_))));
    }

    fn auth_with_claims(
        claims: &TestClaims,
        domain: Option<&str>,
    ) -> Result<AuthenticatedUser, AppError> {
        let (enc, dec) = {
            let mut rng = rand::thread_rng();
            let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
            let pub_key = RsaPublicKey::from(&priv_key);
            let priv_pem = priv_key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
            let pub_pem = pub_key.to_public_key_pem(LineEnding::LF).unwrap();
            (
                EncodingKey::from_rsa_pem(priv_pem.as_bytes()).unwrap(),
                DecodingKey::from_rsa_pem(pub_pem.as_bytes()).unwrap(),
            )
        };
        let token = make_token(&enc, claims);
        let req = actix_web::test::TestRequest::default()
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_http_request();
        extract_authenticated_user(&req, &dec, "http://masterless-vaultwarden:80", domain)
    }

    #[test]
    fn rejects_tokens_without_required_access_claims() {
        let uid = Uuid::new_v4().to_string();
        let base = valid_claims(&uid, "https://vw.example.com|login");

        let mut no_amr = base;
        no_amr.amr = vec![];
        assert!(auth_with_claims(&no_amr, Some("https://vw.example.com")).is_err());

        let mut no_scope = valid_claims(&uid, "https://vw.example.com|login");
        no_scope.scope = vec!["offline_access".to_string()];
        assert!(auth_with_claims(&no_scope, Some("https://vw.example.com")).is_err());

        let mut no_device = valid_claims(&uid, "https://vw.example.com|login");
        no_device.device = String::new();
        assert!(auth_with_claims(&no_device, Some("https://vw.example.com")).is_err());

        let mut future_nbf = valid_claims(&uid, "https://vw.example.com|login");
        future_nbf.nbf = (chrono::Utc::now().timestamp() + 3600) as u64;
        assert!(auth_with_claims(&future_nbf, Some("https://vw.example.com")).is_err());
    }

    #[test]
    fn rejects_the_internal_issuer_when_a_public_domain_is_configured() {
        let uid = Uuid::new_v4().to_string();
        let internal = valid_claims(&uid, "http://masterless-vaultwarden:80|login");
        assert!(auth_with_claims(&internal, Some("https://cofre.example.com")).is_err());
        let public = valid_claims(&uid, "https://cofre.example.com|login");
        assert!(auth_with_claims(&public, Some("https://cofre.example.com")).is_ok());
    }

}
