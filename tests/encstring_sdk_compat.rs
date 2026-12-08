//! Wire compatibility with the real Bitwarden implementation.
//!
//! Everything else in this repo decrypts with helpers written here, which only
//! proves we agree with ourselves. This test seals a value with our code and
//! opens it with `bitwarden-crypto` — the crate the web vault compiles to wasm
//! — so a change in the `EncString` layout (field order, MAC input, padding)
//! fails here instead of in a browser console.
//!
//! `bitwarden-crypto` is pinned to the 2.x line because 3.x and 4.x require a
//! newer rustc than the toolchain this project builds with.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bitwarden_crypto::{EncString, KeyDecryptable, SymmetricCryptoKey};
use vaultwarden_masterless::crypto::encrypt_string_type2;

fn sdk() -> (SymmetricCryptoKey, String) {
    let raw: Vec<u8> = (0u8..64).collect();
    let b64 = B64.encode(&raw);
    (SymmetricCryptoKey::try_from(b64.clone()).unwrap(), b64)
}

#[test]
fn the_sdk_decrypts_what_we_seal() {
    let (key, key_b64) = sdk();
    let sealed = encrypt_string_type2("TI", &key_b64).unwrap();

    let enc: EncString = sealed.parse().unwrap();
    let plain: String = enc.decrypt_with_key(&key).unwrap();
    assert_eq!(plain, "TI");
}

#[test]
fn the_sdk_reads_the_collection_names_we_provision() {
    let (key, key_b64) = sdk();
    for name in ["TI", "Imprensa", "Cadastro", "Financeiro", "convênio"] {
        let sealed = encrypt_string_type2(name, &key_b64).unwrap();
        let enc: EncString = sealed.parse().unwrap();
        let plain: String = enc.decrypt_with_key(&key).unwrap();
        assert_eq!(plain, name);
    }
}

#[test]
fn the_sdk_rejects_the_two_field_layout_we_shipped_once() {
    let (_, key_b64) = sdk();
    let sealed = encrypt_string_type2("TI", &key_b64).unwrap();
    let parts: Vec<&str> = sealed.trim_start_matches("2.").split('|').collect();
    let two_field = format!("2.{}|{}", parts[1], parts[2]);

    // This is what the web vault logged: "The encrypted string is malformed and
    // cannot be decrypted" — the shape must never come back.
    assert!(two_field.parse::<EncString>().is_err());
}
