//! Behaviour of the automatic SSO entry point at the HTTP layer.
//!
//! The entry point is not a redirect any more: the proxy serves the web vault
//! document and appends a bootstrap that reads `location.hash`. A redirect on
//! `/` cannot work, because the hash never reaches the server — and a `302`
//! there would replace a desktop/browser-extension SSO request (`#/sso?clientId=…`)
//! and drop its `state` and `codeChallenge`.
//!
//! So these tests run against a stub upstream that returns a web vault document
//! and assert what the browser would receive.

use std::sync::Arc;

use actix_web::{http::header, test, web, App, HttpRequest, HttpResponse, HttpServer};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::{RsaPrivateKey, RsaPublicKey};

use vaultwarden_masterless::api::AppState;
use vaultwarden_masterless::config::Config;
use vaultwarden_masterless::crypto::VaultKeyManager;
use vaultwarden_masterless::db::Database;
use vaultwarden_masterless::proxy;

const DOC: &str = "<!doctype html><html><body><app-root></app-root></body></html>";

/// Minimal stand-in for Vaultwarden: every request gets the web vault document.
async fn stub_upstream() -> String {
    let server = HttpServer::new(|| {
        App::new().default_service(web::to(|_req: HttpRequest| async {
            HttpResponse::Ok()
                .content_type("text/html; charset=utf-8")
                .body(DOC)
        }))
    })
    .workers(1)
    .bind(("127.0.0.1", 0))
    .unwrap();
    let port = server.addrs()[0].port();
    tokio::spawn(server.run());
    format!("http://127.0.0.1:{port}")
}

fn state(upstream: &str, auto_sso: bool, identifier: &str) -> web::Data<AppState> {
    let private = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    let public = RsaPublicKey::from(&private);
    let app_priv = private.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    let app_pub = public.to_public_key_pem(LineEnding::LF).unwrap();

    let db = Database::open(":memory:").unwrap();
    let crypto = VaultKeyManager::new(&app_priv, &app_pub).unwrap();
    crypto.bootstrap_wrapping_key(&db).unwrap();

    let config = Config {
        host: "127.0.0.1".into(),
        port: 8484,
        vaultwarden_url: upstream.into(),
        vaultwarden_rsa_public_key_file: String::new(),
        database_path: ":memory:".into(),
        rsa_private_key_file: String::new(),
        rsa_public_key_file: String::new(),
        log_level: "error".into(),
        proxy_enabled: true,
        user_keys_url: "https://vault.example.com/user-keys".into(),
        rotation_interval_hours: 0,
        domain: Some("https://vault.example.com".into()),
        tls_cert_file: None,
        tls_key_file: None,
        synthetic_org_name: "Vaultwarden Masterless".into(),
        synthetic_org_identifier: "vaultwarden-masterless".into(),
        build_sha: String::new(),
        compat_vw_version: "1.37.5".into(),
        compat_kc_version: "26.3.4".into(),
        compat_clients: "{}".into(),
        compat_last_tested: "2026-09-18".into(),
        compat_status_url: String::new(),
        allow_key_replacement: false,
        auto_sso_enabled: auto_sso,
        auto_sso_identifier: identifier.into(),
        provisioning: None,
        trusted_device_days: 30,
        trusted_device_database_url: None,
    };

    web::Data::new(AppState {
        db: Arc::new(db),
        crypto: Arc::new(crypto),
        config: Arc::new(config),
        vw_decoding_key: jsonwebtoken::DecodingKey::from_secret(b"x"),
        http_client: reqwest::Client::new(),
        sso_cookies: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        vw_version: tokio::sync::Mutex::new(None),
        provisioning: None,
        trusted_device_db: None,
        trusted_codes: tokio::sync::Mutex::new(std::collections::HashMap::new()),
    })
}

macro_rules! app {
    ($state:expr) => {
        test::init_service(
            App::new()
                .app_data($state.clone())
                .default_service(web::route().to(proxy::proxy_handler)),
        )
        .await
    };
}

async fn body_of(resp: actix_web::dev::ServiceResponse) -> String {
    let bytes = test::read_body(resp).await;
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[actix_web::test]
async fn entry_point_serves_the_document_with_the_bootstrap() {
    let upstream = stub_upstream().await;
    let app = app!(state(&upstream, true, "lag0"));

    let req = test::TestRequest::get()
        .uri("/")
        .insert_header(("Accept", "text/html,application/xhtml+xml"))
        .to_request();
    let resp = test::call_service(&app, req).await;

    // Never a redirect: 302 on `/` would drop a client's SSO fragment.
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get(header::LOCATION).is_none());
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store",
        "the document differs per request"
    );

    let cookies: Vec<String> = resp
        .headers()
        .get_all("set-cookie")
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    assert!(
        cookies.iter().any(|c| c.starts_with("VW_ML_SSO_ATTEMPT=1")),
        "the document must mark the attempt to avoid a loop: {cookies:?}"
    );

    let body = body_of(resp).await;
    assert!(body.contains(r#"id="vwml-autologin""#), "{body}");
    assert!(body.contains(r#"data-identifier="lag0""#), "{body}");
    assert!(body.contains(r#"data-redirect="1""#), "{body}");
    // Still a usable document.
    assert!(body.contains("<app-root></app-root>"));
    assert!(body.trim_end().ends_with("</body></html>"));
}

#[actix_web::test]
async fn a_marked_or_authenticated_browser_still_starts_at_the_idp() {
    let upstream = stub_upstream().await;
    let app = app!(state(&upstream, true, "lag0"));

    for cookie in ["VW_ML_SSO_ATTEMPT=1", "VW_ML_SESSION=1"] {
        let req = test::TestRequest::get()
            .uri("/")
            .insert_header(("Accept", "text/html"))
            .insert_header(("Cookie", cookie))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
        let body = body_of(resp).await;
        // Cookies used to suppress the redirect; they no longer do, because a
        // gateway or an iframe can withhold them and the user then lands on a
        // password form that SSO_ONLY cannot satisfy. Every entry document
        // starts at the IdP; the page's own 20 s guard stops a loop.
        assert!(body.contains(r#"data-redirect="1""#), "{cookie}: {body}");
        assert!(body.contains(r#"data-identifier="lag0""#), "{body}");
    }
}

#[actix_web::test]
async fn non_document_requests_are_proxied_untouched() {
    let upstream = stub_upstream().await;
    let app = app!(state(&upstream, true, "lag0"));

    for (uri, accept) in [
        ("/", "application/json"),
        ("/api/sync", "text/html"),
        ("/?autologin=off", "text/html"),
        ("/sso-connector.html", "text/html"),
    ] {
        let req = test::TestRequest::get()
            .uri(uri)
            .insert_header(("Accept", accept))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200, "{uri}");
        let body = body_of(resp).await;
        assert!(
            !body.contains("vwml-autologin"),
            "{uri} must pass through: {body}"
        );
    }
}

#[actix_web::test]
async fn disabled_feature_changes_nothing() {
    let upstream = stub_upstream().await;
    let app = app!(state(&upstream, false, "lag0"));

    let req = test::TestRequest::get()
        .uri("/")
        .insert_header(("Accept", "text/html"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body = body_of(resp).await;
    assert!(!body.contains("vwml-autologin"));
}
