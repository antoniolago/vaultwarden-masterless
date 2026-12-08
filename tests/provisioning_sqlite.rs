//! Provisioning against a real Vaultwarden SQLite schema.
//!
//! The DDL below is copied from `vaultwarden/server:1.37.3` (the schema it
//! creates on first start). Keeping it verbatim is the point: if a column this
//! module relies on changes, this test fails here instead of on a login.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;

use vaultwarden_masterless::crypto::VaultKeyManager;
use vaultwarden_masterless::db::Database;
use vaultwarden_masterless::provisioning::{
    GroupSourceConfig, GroupSpec, OrganizationConfig, PermissionSpec, Provisioner,
    ProvisioningConfig,
};

const VW_DDL: &str = r#"
CREATE TABLE users (
  uuid TEXT NOT NULL PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  public_key TEXT
);
CREATE TABLE organizations (
  uuid TEXT NOT NULL PRIMARY KEY,
  name TEXT NOT NULL,
  billing_email TEXT NOT NULL,
  private_key TEXT,
  public_key TEXT
);
CREATE TABLE users_organizations (
  uuid TEXT NOT NULL PRIMARY KEY,
  user_uuid TEXT NOT NULL,
  org_uuid TEXT NOT NULL,
  access_all BOOLEAN NOT NULL,
  akey TEXT NOT NULL,
  status INTEGER NOT NULL,
  atype INTEGER NOT NULL,
  reset_password_key TEXT,
  external_id TEXT,
  invited_by_email TEXT DEFAULT NULL,
  UNIQUE (user_uuid, org_uuid)
);
CREATE TABLE groups (
  uuid TEXT NOT NULL PRIMARY KEY,
  organizations_uuid TEXT NOT NULL,
  name TEXT NOT NULL,
  access_all BOOLEAN NOT NULL,
  external_id TEXT NULL,
  creation_date TIMESTAMP NOT NULL,
  revision_date TIMESTAMP NOT NULL
);
CREATE TABLE groups_users (
  groups_uuid TEXT NOT NULL,
  users_organizations_uuid TEXT NOT NULL,
  UNIQUE (groups_uuid, users_organizations_uuid)
);
CREATE TABLE collections (
  uuid TEXT NOT NULL PRIMARY KEY,
  org_uuid TEXT NOT NULL,
  name TEXT NOT NULL,
  external_id TEXT
);
CREATE TABLE collections_groups (
  collections_uuid TEXT NOT NULL,
  groups_uuid TEXT NOT NULL,
  read_only BOOLEAN NOT NULL,
  hide_passwords BOOLEAN NOT NULL,
  manage BOOLEAN NOT NULL DEFAULT 0,
  UNIQUE (collections_uuid, groups_uuid)
);
"#;

fn user_keys() -> (String, RsaPrivateKey) {
    let private = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    let public_pem = RsaPublicKey::from(&private)
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    // Bitwarden stores base64(PEM) in users.public_key.
    (B64.encode(public_pem.as_bytes()), private)
}

fn app_keys() -> (String, String) {
    let private = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    (
        private.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
        RsaPublicKey::from(&private)
            .to_public_key_pem(LineEnding::LF)
            .unwrap(),
    )
}

#[tokio::test]
async fn provisions_org_groups_and_collections_idempotently() {
    let dir = tempfile::tempdir().unwrap();
    let vw_path = dir.path().join("vw.sqlite3");
    let vw_path_str = vw_path.to_str().unwrap().to_string();

    {
        let conn = rusqlite::Connection::open(&vw_path).unwrap();
        conn.execute_batch(VW_DDL).unwrap();
        let (pubkey_b64, _) = user_keys();
        conn.execute(
            "INSERT INTO users (uuid, email, public_key) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                "11111111-1111-4111-8111-111111111111",
                "alice@lag0.test",
                pubkey_b64
            ],
        )
        .unwrap();
        // A second user with no public key yet (account created, no client).
        conn.execute(
            "INSERT INTO users (uuid, email, public_key) VALUES (?1, ?2, NULL)",
            rusqlite::params!["22222222-2222-4222-8222-222222222222", "bob@lag0.test"],
        )
        .unwrap();
    }

    let (app_priv, app_pub) = app_keys();
    let store =
        Arc::new(Database::open(dir.path().join("masterless.db").to_str().unwrap()).unwrap());
    let crypto = Arc::new(VaultKeyManager::new(&app_priv, &app_pub).unwrap());
    crypto.bootstrap_wrapping_key(&store).unwrap();

    let mut groups = BTreeMap::new();
    groups.insert(
        "admins".to_string(),
        vaultwarden_masterless::provisioning::GroupSpec {
            collections: [
                ("infra".to_string(), PermissionSpec::Simple("manage".into())),
                ("apps".to_string(), PermissionSpec::Simple("read".into())),
            ]
            .into_iter()
            .collect(),
        },
    );
    groups.insert(
        "devs".to_string(),
        vaultwarden_masterless::provisioning::GroupSpec {
            collections: [("apps".to_string(), PermissionSpec::Simple("write".into()))]
                .into_iter()
                .collect(),
        },
    );

    let mut members = BTreeMap::new();
    members.insert("alice@lag0.test".to_string(), vec!["admins".to_string()]);

    let cfg = ProvisioningConfig {
        enabled: true,
        database_url: format!("sqlite://{vw_path_str}"),
        organization: OrganizationConfig {
            name: "Lag0".into(),
            billing_email: "billing@lag0.test".into(),
            owner_email: None,
        },
        groups,
        group_source: GroupSourceConfig::Static { members },
        prune: true,
    };

    let provisioner = Provisioner::new(cfg, store.clone(), crypto.clone())
        .await
        .unwrap();

    let first = provisioner.reconcile("alice@lag0.test").await.unwrap();
    assert_eq!(first.groups, vec!["admins"]);
    assert_eq!(first.collections, vec!["apps", "infra"]);
    assert!(!first.deferred);

    // The organisation key is sealed in masterless's own store.
    let org_uuid = provisioner.organization_uuid();
    assert!(store.get_org_key(&org_uuid).unwrap().is_some());

    let conn = rusqlite::Connection::open(&vw_path).unwrap();
    let (_member_uuid, akey, status, atype): (String, String, i64, i64) = conn
        .query_row(
            "SELECT uuid, akey, status, atype FROM users_organizations WHERE org_uuid = ?1",
            [&org_uuid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(status, 2, "membership must be Confirmed");
    assert_eq!(atype, 2, "plain member");
    assert!(akey.starts_with("3."), "RSA-OAEP EncString, got {akey}");

    let n_collections: i64 = conn
        .query_row("SELECT count(*) FROM collections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n_collections, 2);

    // A collection name is vault data: it has to be sealed with the
    // organisation key, or every client renders "[error: cannot decrypt]".
    let org_key_b64 = crypto
        .unseal_vault_key(&store.get_org_key(&org_uuid).unwrap().unwrap())
        .unwrap();
    let org_key = B64.decode(&org_key_b64).unwrap();
    for (name, external_id) in [
        ("infra", "infra"),
        ("apps", "apps"),
    ] {
        let stored: String = conn
            .query_row(
                "SELECT name FROM collections WHERE external_id = ?1",
                [external_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            stored.starts_with("2."),
            "collection name must be a type 2 EncString, got {stored}"
        );
        assert_eq!(
            decrypt_type2(&stored, &org_key),
            name,
            "and it must decrypt to the configured name"
        );
    }

    let n_group_links: i64 = conn
        .query_row("SELECT count(*) FROM collections_groups", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n_group_links, 2);

    let (read_only, manage): (i64, i64) = conn
        .query_row(
            "SELECT cg.read_only, cg.manage FROM collections_groups cg
             JOIN collections c ON c.uuid = cg.collections_uuid
             WHERE c.external_id = 'infra'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((read_only, manage), (0, 1));

    // Second run: nothing is duplicated, nothing changes.
    let second = provisioner.reconcile("alice@lag0.test").await.unwrap();
    assert_eq!(second.groups, first.groups);
    let n_members: i64 = conn
        .query_row("SELECT count(*) FROM users_organizations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n_members, 1);
    let n_groups: i64 = conn
        .query_row("SELECT count(*) FROM groups", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n_groups, 1);
    let n_collections_again: i64 = conn
        .query_row("SELECT count(*) FROM collections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n_collections_again, 2);
    let n_links_again: i64 = conn
        .query_row("SELECT count(*) FROM collections_groups", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n_links_again, 2);
    drop(conn);

    // A user without a public key is deferred instead of half-provisioned.
    let bob = provisioner.reconcile("bob@lag0.test").await.unwrap();
    assert!(bob.deferred);
    assert!(bob.groups.is_empty());
}

#[tokio::test]
async fn idp_failure_and_unchanged_key_leave_memberships_alone() {
    let dir = tempfile::tempdir().unwrap();
    let vw_path = dir.path().join("vw.sqlite3");
    {
        let conn = rusqlite::Connection::open(&vw_path).unwrap();
        conn.execute_batch(VW_DDL).unwrap();
        let (pubkey_b64, _) = user_keys();
        conn.execute(
            "INSERT INTO users (uuid, email, public_key) VALUES ('u1', 'dave@lag0.test', ?1)",
            [&pubkey_b64],
        )
        .unwrap();
    }

    let (app_priv, app_pub) = app_keys();
    let store = Arc::new(Database::open(dir.path().join("m.db").to_str().unwrap()).unwrap());
    let crypto = Arc::new(VaultKeyManager::new(&app_priv, &app_pub).unwrap());
    crypto.bootstrap_wrapping_key(&store).unwrap();

    let mut members = BTreeMap::new();
    members.insert("dave@lag0.test".to_string(), vec!["admins".to_string()]);
    let collect = |source| ProvisioningConfig {
        enabled: true,
        database_url: format!("sqlite://{}", vw_path.to_str().unwrap()),
        organization: OrganizationConfig {
            name: "Lag0".into(),
            billing_email: "b@lag0.test".into(),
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
        group_source: source,
        prune: true,
    };

    let working = Provisioner::new(
        collect(GroupSourceConfig::Static {
            members: members.clone(),
        }),
        store.clone(),
        crypto.clone(),
    )
    .await
    .unwrap();
    working.reconcile("dave@lag0.test").await.unwrap();

    let read = || -> (String, i64) {
        let conn = rusqlite::Connection::open(&vw_path).unwrap();
        conn.query_row(
            "SELECT akey, (SELECT count(*) FROM groups_users) FROM users_organizations",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    let (first_akey, links) = read();
    assert_eq!(links, 1, "group membership must exist");

    // A second reconcile with the same public key must not rewrite the row: the
    // wrapped key is randomised, so any rewrite shows up as a new ciphertext.
    working.reconcile("dave@lag0.test").await.unwrap();
    assert_eq!(
        read().0,
        first_akey,
        "akey must be stable across reconciles"
    );

    // An IdP that cannot be reached is not "this user has no groups".
    let dead = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        format!("http://127.0.0.1:{port}")
    };
    let broken = Provisioner::new(
        collect(GroupSourceConfig::Http {
            url: dead,
            header: None,
            api_key: None,
        }),
        store.clone(),
        crypto.clone(),
    )
    .await
    .unwrap();
    let outcome = broken.reconcile("dave@lag0.test").await.unwrap();
    assert!(outcome.group_source_failed, "the failure must be reported");
    assert!(outcome.groups.is_empty());

    let (after_akey, links_after) = read();
    assert_eq!(
        links_after, 1,
        "an IdP outage must not prune the membership"
    );
    assert_eq!(after_akey, first_akey, "and must not touch the wrapped key");
}

#[tokio::test]
async fn wrapped_key_decrypts_to_the_stored_org_key() {
    let dir = tempfile::tempdir().unwrap();
    let vw_path = dir.path().join("vw.sqlite3");
    {
        let conn = rusqlite::Connection::open(&vw_path).unwrap();
        conn.execute_batch(VW_DDL).unwrap();
    }
    let (pubkey_b64, private) = user_keys();
    {
        let conn = rusqlite::Connection::open(&vw_path).unwrap();
        conn.execute(
            "INSERT INTO users (uuid, email, public_key) VALUES ('u1', 'carol@lag0.test', ?1)",
            [&pubkey_b64],
        )
        .unwrap();
    }

    let (app_priv, app_pub) = app_keys();
    let store = Arc::new(Database::open(dir.path().join("m.db").to_str().unwrap()).unwrap());
    let crypto = Arc::new(VaultKeyManager::new(&app_priv, &app_pub).unwrap());
    crypto.bootstrap_wrapping_key(&store).unwrap();

    let mut members = BTreeMap::new();
    members.insert("carol@lag0.test".to_string(), vec!["admins".to_string()]);
    let cfg = ProvisioningConfig {
        enabled: true,
        database_url: format!("sqlite://{}", vw_path.to_str().unwrap()),
        organization: OrganizationConfig {
            name: "Lag0".into(),
            billing_email: "b@lag0.test".into(),
            owner_email: None,
        },
        groups: [(
            "admins".to_string(),
            vaultwarden_masterless::provisioning::GroupSpec {
                collections: [("infra".to_string(), PermissionSpec::Simple("read".into()))]
                    .into_iter()
                    .collect(),
            },
        )]
        .into_iter()
        .collect(),
        group_source: GroupSourceConfig::Static { members },
        prune: false,
    };
    let provisioner = Provisioner::new(cfg, store.clone(), crypto.clone())
        .await
        .unwrap();
    provisioner.reconcile("carol@lag0.test").await.unwrap();

    let akey: String = rusqlite::Connection::open(&vw_path)
        .unwrap()
        .query_row("SELECT akey FROM users_organizations", [], |r| r.get(0))
        .unwrap();

    let ciphertext = B64
        .decode(akey.strip_prefix("3.").expect("type 3 EncString"))
        .unwrap();
    let plaintext = private
        .decrypt(Oaep::new::<Sha256>(), &ciphertext)
        .expect("wrapper must decrypt with the user's private key");

    // What the client does next is `SymmetricCryptoKey::try_from(bytes)`, which
    // accepts 32 or 64 bytes and nothing else. Sealing the base64 *text* of the
    // key decrypts fine here — 88 bytes of ASCII — and then fails in every
    // client while loading the vault ("The provided key is not the expected
    // type"). Asserting the length is what makes this test catch that.
    assert_eq!(
        plaintext.len(),
        64,
        "the sealed payload must be the raw organisation key, not its base64 text"
    );

    // Same key the provisioner keeps sealed, byte for byte.
    let org_uuid = provisioner.organization_uuid();
    let sealed = store.get_org_key(&org_uuid).unwrap().unwrap();
    let stored_org_key = crypto.unseal_vault_key(&sealed).unwrap();
    assert_eq!(
        plaintext,
        B64.decode(&stored_org_key).unwrap(),
        "the client must recover exactly the key that seals organisation items"
    );

    // And the whole point of the key: an organisation item sealed with it has
    // to come back. This is the step that was broken in production.
    let item = encrypt_type2("{\"name\":\"servidor\"}", &plaintext);
    assert_eq!(
        decrypt_type2(&item, &plaintext),
        "{\"name\":\"servidor\"}",
        "an organisation item must decrypt with the key the client unwrapped"
    );
}

/// A Bitwarden `EncString` of type 2 (`AesCbc256_HmacSha256_B64`), built the way
/// the clients build it: `2.<base64(iv)>|<base64(ciphertext)>|<base64(hmac)>`.
fn encrypt_type2(plaintext: &str, key: &[u8]) -> String {
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
    use hmac::Mac as _;
    let (enc_key, mac_key) = key.split_at(32);
    let iv = [7u8; 16];
    let ciphertext = cbc::Encryptor::<aes::Aes256>::new(enc_key.into(), &iv.into())
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());

    let mut mac = <hmac::Hmac<Sha256> as hmac::Mac>::new_from_slice(mac_key).unwrap();
    hmac::Mac::update(&mut mac, &iv);
    hmac::Mac::update(&mut mac, &ciphertext);
    let tag = mac.finalize().into_bytes();

    format!(
        "2.{}|{}|{}",
        B64.encode(iv),
        B64.encode(&ciphertext),
        B64.encode(tag)
    )
}

fn decrypt_type2(enc: &str, key: &[u8]) -> String {
    use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
    use hmac::Mac as _;
    let body = enc.strip_prefix("2.").expect("type 2 EncString");
    // The layout Bitwarden writes: iv|data|mac, each base64 (a client-written
    // users.private_key has a 16-byte first field).
    let parts: Vec<&str> = body.split('|').collect();
    assert_eq!(parts.len(), 3, "iv|data|mac, got {}", parts.len());
    let iv = B64.decode(parts[0]).unwrap();
    let ciphertext = B64.decode(parts[1]).unwrap();
    let tag = B64.decode(parts[2]).unwrap();
    assert_eq!(iv.len(), 16, "the IV is 16 bytes");
    assert_eq!(tag.len(), 32, "the MAC is 32 bytes");

    let (enc_key, mac_key) = key.split_at(32);
    let mut mac = <hmac::Hmac<Sha256> as hmac::Mac>::new_from_slice(mac_key).unwrap();
    hmac::Mac::update(&mut mac, &iv);
    hmac::Mac::update(&mut mac, &ciphertext);
    mac.verify_slice(&tag).expect("the MAC must verify with the same key");

    let plaintext = cbc::Decryptor::<aes::Aes256>::new(enc_key.into(), iv[..].into())
        .decrypt_padded_vec_mut::<Pkcs7>(&ciphertext)
        .expect("PKCS#7 padding must validate");
    String::from_utf8(plaintext).unwrap()
}

fn read_akey(path: &std::path::Path) -> String {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row("SELECT akey FROM users_organizations", [], |r| r.get(0))
        .unwrap()
}

fn decapsulate(akey: &str, private: &RsaPrivateKey) -> Vec<u8> {
    let ciphertext = B64
        .decode(akey.strip_prefix("3.").expect("type 3 EncString"))
        .unwrap();
    private
        .decrypt(Oaep::new::<Sha256>(), &ciphertext)
        .expect("the client holds the private key for the public key it registered")
}

/// One provisioner over a fresh Vaultwarden schema and a fresh masterless store.
struct Harness {
    _dir: tempfile::TempDir,
    vw_path: std::path::PathBuf,
    store: Arc<Database>,
    crypto: Arc<VaultKeyManager>,
    provisioner: Provisioner,
}

async fn harness(email: &str, public_key_b64: &str) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let vw_path = dir.path().join("vw.sqlite3");
    {
        let conn = rusqlite::Connection::open(&vw_path).unwrap();
        conn.execute_batch(VW_DDL).unwrap();
        conn.execute(
            "INSERT INTO users (uuid, email, public_key) VALUES ('u1', ?1, ?2)",
            rusqlite::params![email, public_key_b64],
        )
        .unwrap();
    }

    let (app_priv, app_pub) = app_keys();
    let store = Arc::new(Database::open(dir.path().join("m.db").to_str().unwrap()).unwrap());
    let crypto = Arc::new(VaultKeyManager::new(&app_priv, &app_pub).unwrap());
    crypto.bootstrap_wrapping_key(&store).unwrap();

    let mut members = BTreeMap::new();
    members.insert(email.to_string(), vec!["admins".to_string()]);
    let cfg = ProvisioningConfig {
        enabled: true,
        database_url: format!("sqlite://{}", vw_path.to_str().unwrap()),
        organization: OrganizationConfig {
            name: "Lag0".into(),
            billing_email: "b@lag0.test".into(),
            owner_email: None,
        },
        groups: [(
            "admins".to_string(),
            GroupSpec {
                collections: [("infra".to_string(), PermissionSpec::Simple("read".into()))]
                    .into_iter()
                    .collect(),
            },
        )]
        .into_iter()
        .collect(),
        group_source: GroupSourceConfig::Static { members },
        prune: false,
    };
    let provisioner = Provisioner::new(cfg, store.clone(), crypto.clone())
        .await
        .unwrap();

    Harness {
        _dir: dir,
        vw_path,
        store,
        crypto,
        provisioner,
    }
}

#[tokio::test]
async fn provisioning_accepts_the_der_public_key_the_web_client_sends() {
    // The web vault registers `publicKey` as base64 SPKI DER (392 chars for a
    // 2048-bit key) — not base64 PEM. Production stores exactly that shape, so
    // cover it instead of only the PEM variant.
    let private = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    let der = RsaPublicKey::from(&private).to_public_key_der().unwrap();
    let der_b64 = B64.encode(der.as_bytes());
    assert!(!der_b64.contains("BEGIN"), "DER, not PEM");

    let h = harness("der@lag0.test", &der_b64).await;
    h.provisioner.reconcile("der@lag0.test").await.unwrap();

    let plaintext = decapsulate(&read_akey(&h.vw_path), &private);
    assert_eq!(
        plaintext.len(),
        64,
        "raw key bytes, ready for SymmetricCryptoKey"
    );
}

#[tokio::test]
async fn an_akey_written_by_an_older_wrap_is_rewritten_with_the_same_public_key() {
    let (pubkey_b64, private) = user_keys();
    let h = harness("heal@lag0.test", &pubkey_b64).await;
    h.provisioner.reconcile("heal@lag0.test").await.unwrap();

    // A row from before the wrap format was versioned: the public key did not
    // change, so a key-only fingerprint would still match, but the payload is
    // not what the client can decapsulate. It has to be rewritten on the next
    // login — otherwise every affected account stays broken until someone edits
    // SQL by hand.
    {
        let conn = rusqlite::Connection::open(&h.vw_path).unwrap();
        conn.execute("UPDATE users_organizations SET akey = '3.AAAA'", [])
            .unwrap();
    }
    h.store
        .set_membership_fingerprint(&h.provisioner.organization_uuid(), "u1", "legacy-bare-sha")
        .unwrap();

    h.provisioner.reconcile("heal@lag0.test").await.unwrap();

    let akey = read_akey(&h.vw_path);
    assert_ne!(akey, "3.AAAA", "a stale wrap must not survive a reconcile");
    assert_eq!(decapsulate(&akey, &private).len(), 64);
}

#[tokio::test]
async fn a_plain_collection_name_is_resealed_with_the_organisation_key() {
    let (pubkey_b64, _private) = user_keys();
    let h = harness("cols@lag0.test", &pubkey_b64).await;
    h.provisioner.reconcile("cols@lag0.test").await.unwrap();

    // A row written before names were sealed holds plain text, which every
    // client renders as "[error: cannot decrypt]".
    let set_name = |value: &str| {
        rusqlite::Connection::open(&h.vw_path)
            .unwrap()
            .execute(
                "UPDATE collections SET name = ?1 WHERE external_id = 'infra'",
                [value],
            )
            .unwrap();
    };
    let read_name = || -> String {
        rusqlite::Connection::open(&h.vw_path)
            .unwrap()
            .query_row(
                "SELECT name FROM collections WHERE external_id = 'infra'",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };

    let org = h.provisioner.organization_uuid();
    let org_key = B64
        .decode(h.crypto.unseal_vault_key(&h.store.get_org_key(&org).unwrap().unwrap()).unwrap())
        .unwrap();

    // The first sealing attempt wrote the right prefix with the wrong field
    // layout (`2.<iv||data>|<mac>`), which the client rejects as malformed.
    let broken = "2.uQ9qGeiNxISO5E2WQ0wytbPiFYKw8HeG5c6fAZxwxtw=|EWx267+9PQRiSAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    for bad in ["infra", broken] {
        set_name(bad);
        h.provisioner.reconcile("cols@lag0.test").await.unwrap();

        let stored = read_name();
        assert!(
            stored.starts_with("2.") && stored.split('|').count() == 3,
            "'{}' must be replaced by an iv|data|mac EncString, got {stored}",
            &bad[..bad.len().min(12)]
        );
        assert_eq!(
            decrypt_type2(&stored, &org_key),
            "infra",
            "and it must decrypt to the configured name"
        );
    }
}
