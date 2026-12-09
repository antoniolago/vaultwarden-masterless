//! Which account does this browser belong to?
//!
//! The web vault keeps Vaultwarden's "remember this device for 30 days" token in
//! local storage, **keyed by account email**
//! (`emailTwoFactorTokenRecord`, see `TokenService.getTwoFactorToken(email)`).
//! It only looks that token up when the login knows the email:
//!
//! ```js
//! // sso logIn strategy, web vault 2026.10.1
//! new TokenRequest(code, codeVerifier, redirectUrl,
//!                  await this.buildTwoFactor(input.twoFactor, input.email), device)
//! buildTwoFactor(explicit, email) { if (email) { token = await getTwoFactorToken(email) ... } }
//! ```
//!
//! An SSO login never asks for an email, so `input.email` is empty, the token is
//! never looked up, and the user is challenged for the second factor on every
//! login even with "remember me" ticked. That is upstream behaviour, and it was
//! closed as a client-side limitation (dani-garcia/vaultwarden#7416, #6191).
//!
//! The web vault *does* accept the email as a route parameter:
//!
//! ```js
//! // SsoComponent.ngOnInit
//! this.email = params.email ?? await this.ssoLoginService.getSsoEmail();
//! ```
//!
//! so `#/sso?identifier=<id>&email=<address>` restores the native behaviour: the
//! client finds **its own** token and presents it, and Vaultwarden validates it
//! exactly as it does for a password login. Nothing secret crosses this endpoint
//! — it answers with an email address, and only for a device that already holds a
//! live remember token. A browser that never completed 2FA gets nothing, sends
//! nothing, and is asked for the second factor: the failure mode is the current
//! behaviour, not a bypass.

use actix_web::{web, HttpRequest, HttpResponse};

use crate::api::AppState;

/// Where the page asks the question. Served by the proxy, so it is same-origin
/// and survives whatever gateway sits in front (nothing is a redirect).
pub const PATH: &str = "/vwml/remember-hint";

/// The `device` query parameter, accepted only when it looks like the device
/// identifier Vaultwarden stores (a UUID). Anything else cannot match a row and
/// would only turn this into an oracle for junk.
pub fn device_from_query(query: Option<&str>) -> Option<String> {
    let query = query?;
    let (_, value) = url::form_urlencoded::parse(query.as_bytes()).find(|(key, _)| key == "device")?;
    let value = value.trim();
    let shaped = value.len() == 36
        && value
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-');
    shaped.then(|| value.to_ascii_lowercase())
}

/// `GET /vwml/remember-hint?device=<uuid>` → `{"email": "..."}` or 404.
pub async fn handle(state: web::Data<AppState>, req: HttpRequest) -> HttpResponse {
    if !state.config.sso_email_hint {
        return HttpResponse::NotFound().finish();
    }
    let Some(device) = device_from_query(req.uri().query()) else {
        return HttpResponse::BadRequest().finish();
    };
    // The lookup needs Vaultwarden's database (`VW_DATABASE_URL`, or the URL a
    // deployment already gave `PROVISIONING_CONFIG`). Without it the hint simply
    // does not answer and the login behaves as it does today.
    let Some(vw_db) = state.vw_db.as_ref() else {
        return HttpResponse::NotFound().finish();
    };
    match vw_db.email_for_remember_device(&device).await {
        Ok(Some(email)) => HttpResponse::Ok()
            .insert_header(("Cache-Control", "no-store"))
            .json(serde_json::json!({ "email": email })),
        Ok(None) => {
            tracing::debug!("remember hint: device {device} has no live remember token");
            HttpResponse::NotFound().finish()
        }
        Err(e) => {
            tracing::warn!("remember hint: lookup failed for device {device}: {e}");
            HttpResponse::ServiceUnavailable().finish()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_a_device_identifier() {
        assert_eq!(
            device_from_query(Some("device=9f1c2f0a-3b4d-4c5e-8f60-123456789abc")),
            Some("9f1c2f0a-3b4d-4c5e-8f60-123456789abc".to_string())
        );
        assert_eq!(
            device_from_query(Some("x=1&device=ABCDEF01-2345-6789-ABCD-EF0123456789")),
            Some("abcdef01-2345-6789-abcd-ef0123456789".to_string()),
            "case is normalised, because Vaultwarden stores lower case"
        );
    }

    #[test]
    fn refuses_anything_that_cannot_be_a_device() {
        assert_eq!(device_from_query(None), None);
        assert_eq!(device_from_query(Some("")), None);
        assert_eq!(device_from_query(Some("device=")), None);
        assert_eq!(
            device_from_query(Some("device=1%27%20OR%201%3D1")),
            None,
            "no SQL, no wildcards: the lookup is fully parameterised anyway"
        );
        assert_eq!(device_from_query(Some("device=not-a-uuid")), None);
        assert_eq!(device_from_query(Some("other=9f1c2f0a-3b4d-4c5e-8f60-123456789abc")), None);
    }
}
