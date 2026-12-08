//! Optional live check against a real Vaultwarden instance.
//!
//! Ignored by default: it needs a Vaultwarden database and a running server.
//!
//! ```text
//! VW_LIVE_DB=/tmp/vwlab/data/db.sqlite3 \
//! VW_LIVE_URL=http://127.0.0.1:18081 \
//! VW_LIVE_EMAIL=alice@lag0.test \
//!   cargo test --test provisioning_live -- --ignored --nocapture
//! ```
//!
//! It seeds the user directly in Vaultwarden's database (the HTTP registration
//! endpoint no longer exists in 1.37.5, and production instances usually have
//! signups disabled), reconciles the organisation, then asks the running
//! Vaultwarden for `/api/sync` and asserts the organisation and the
//! group-granted collection are actually served to the client. Vaultwarden must
//! run with `ORG_GROUPS_ENABLED=true`.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::{RsaPrivateKey, RsaPublicKey};

use vaultwarden_masterless::crypto::VaultKeyManager;
use vaultwarden_masterless::db::Database;
use vaultwarden_masterless::provisioning::{
    GroupSourceConfig, OrganizationConfig, PermissionSpec, Provisioner, ProvisioningConfig,
};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set"))
}

const PASSWORD: &str = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
/// Login only needs PBKDF2 to match what is stored; keep the fixture fast.
const SEED_ITERATIONS: u32 = 1_000;

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
    use hmac::Mac;
    let prf = |data: &[u8]| -> Vec<u8> {
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(password).unwrap();
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    };
    let mut block = salt.to_vec();
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = prf(&block);
    let mut out = u.clone();
    for _ in 1..iterations {
        u = prf(&u);
        for (a, b) in out.iter_mut().zip(u.iter()) {
            *a ^= *b;
        }
    }
    out
}

fn seed_user(db_path: &str, email: &str, public_key_b64: &str) {
    let conn = rusqlite::Connection::open(db_path).unwrap();
    let uuid = uuid::Uuid::new_v4().to_string();
    let salt: [u8; 16] = rand::random();
    let hash = pbkdf2_sha256(PASSWORD.as_bytes(), &salt, SEED_ITERATIONS);
    // Upsert so the test is re-runnable without touching dependants (devices).
    conn.execute(
        "INSERT INTO users
         (uuid, created_at, updated_at, email, name, password_hash, salt, password_iterations,
          akey, private_key, public_key, security_stamp, equivalent_domains, excluded_globals,
          client_kdf_type, client_kdf_iter)
         VALUES (?1, datetime('now'), datetime('now'), ?2, 'Live Test', ?3, ?4, ?5,
                 'k', 'epk', ?6, 'stamp', '[]', '[]', 0, ?5)
         ON CONFLICT(email) DO UPDATE SET
           password_hash = excluded.password_hash,
           salt = excluded.salt,
           password_iterations = excluded.password_iterations,
           public_key = excluded.public_key,
           equivalent_domains = excluded.equivalent_domains,
           excluded_globals = excluded.excluded_globals",
        rusqlite::params![uuid, email, hash, salt.to_vec(), SEED_ITERATIONS, public_key_b64],
    )
    .unwrap();
}

async fn login(url: &str, email: &str) -> String {
    let resp = reqwest::Client::new()
        .post(format!("{url}/identity/connect/token"))
        .form(&[
            ("grant_type", "password"),
            ("client_id", "web"),
            ("username", email),
            ("password", PASSWORD),
            ("scope", "api offline_access"),
            ("device_identifier", "adf2a1c0-1111-4222-8333-444455556666"),
            ("device_name", "live-test"),
            ("device_type", "10"),
        ])
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "login returned {}", resp.status());
    let body: serde_json::Value = resp.json().await.unwrap();
    body["access_token"].as_str().unwrap().to_string()
}

#[tokio::test]
#[ignore = "needs a running Vaultwarden (VW_LIVE_URL / VW_LIVE_DB)"]
async fn live_instance_serves_the_provisioned_org() {
    let url = env("VW_LIVE_URL");
    let db_path = env("VW_LIVE_DB");
    let email = env("VW_LIVE_EMAIL");

    let private = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    let public_pem = RsaPublicKey::from(&private)
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let public_b64 = B64.encode(public_pem.as_bytes());

    seed_user(&db_path, &email, &public_b64);

    let dir = tempfile::tempdir().unwrap();
    let (app_priv, app_pub) = {
        let k = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
        (
            k.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
            RsaPublicKey::from(&k).to_public_key_pem(LineEnding::LF).unwrap(),
        )
    };
    let store = Arc::new(Database::open(dir.path().join("m.db").to_str().unwrap()).unwrap());
    let crypto = Arc::new(VaultKeyManager::new(&app_priv, &app_pub).unwrap());
    crypto.bootstrap_wrapping_key(&store).unwrap();

    let mut members = BTreeMap::new();
    members.insert(email.clone(), vec!["admins".to_string()]);
    let cfg = ProvisioningConfig {
        enabled: true,
        database_url: format!("sqlite://{db_path}"),
        organization: OrganizationConfig {
            name: "Lag0 Live".into(),
            billing_email: "billing@lag0.test".into(),
            owner_email: None,
        },
        groups: [(
            "admins".to_string(),
            vaultwarden_masterless::provisioning::GroupSpec {
                collections: [("infra".to_string(), PermissionSpec::Simple("manage".into()))]
                    .into_iter()
                    .collect(),
            },
        )]
        .into_iter()
        .collect(),
        group_source: GroupSourceConfig::Static { members },
        prune: false,
    };
    let provisioner = Provisioner::new(cfg, store, crypto).await.unwrap();
    let outcome = provisioner.reconcile(&email).await.unwrap();
    println!("reconcile outcome: {outcome:?}");

    let token = login(&url, &email).await;
    let sync: serde_json::Value = reqwest::Client::new()
        .get(format!("{url}/api/sync"))
        .bearer_auth(&token)
        // 1.37.5 rejects API calls without a client version.
        .header("Bitwarden-Client-Version", "2026.1.0")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let orgs = sync["profile"]["organizations"].as_array().cloned().unwrap_or_default();
    let org_names: Vec<&str> = orgs.iter().filter_map(|o| o["name"].as_str()).collect();
    println!("organizations: {org_names:?}");
    assert!(
        org_names.contains(&"Lag0 Live"),
        "organisation missing from sync: {org_names:?}"
    );

    let key = orgs
        .iter()
        .find(|o| o["name"] == "Lag0 Live")
        .and_then(|o| o["key"].as_str())
        .unwrap_or_default();
    assert!(key.starts_with("3."), "org key must be RSA-OAEP, got {key:?}");

    let collections = sync["collections"].as_array().cloned().unwrap_or_default();
    let names: Vec<&str> = collections.iter().filter_map(|c| c["name"].as_str()).collect();
    println!("collections: {names:?}");
    assert!(
        names.contains(&"infra"),
        "group-granted collection missing from sync: {names:?}"
    );
}
