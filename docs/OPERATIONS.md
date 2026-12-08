# Operations

What is stored, how it is protected, how it rotates, and what to back up.

## What the proxy holds

| Thing | Where | Loss means |
|---|---|---|
| Vault keys of every user | SQLite, AES-256-GCM | — |
| **Wrapping secret** | SQLite, RSA-OAEP-SHA256-wrapped | vaults unreadable without it |
| RSA private key | filesystem (`RSA_PRIVATE_KEY_FILE`) | wrapping secret cannot be unwrapped → vaults unreadable |

Three layers, in order:

1. Each user's vault key is encrypted with **AES-256-GCM** under a 256-bit
   **wrapping secret**.
2. The wrapping secret is wrapped with **RSA-OAEP-SHA256** and stored in the
   database.
3. The RSA private key lives on the filesystem (HSM/KMS is a natural extension,
   not implemented).

**Back up both** the database and the RSA private key, separately. Neither is
useful alone and together they are the vault.

## Wrapping-secret rotation

`ROTATION_INTERVAL_HOURS` (default `0` = off) enables automatic re-wrapping.
Each rotation:

1. decrypts every user key with the **old** secret,
2. generates a new secret,
3. re-encrypts every key with it,
4. RSA-wraps the new secret and stores it,
5. commits everything in **one atomic database transaction**.

If any step fails the database is left exactly as it was — no partial state, no
lost key. Rotation runs on startup and then hourly.

```bash
ROTATION_INTERVAL_HOURS=720   # every 30 days
```

Because rotation re-wraps the secret with whatever RSA key is configured, it is
also how an RSA key change is applied:

1. keep the old private key available,
2. decrypt the wrapping secret with it,
3. re-encrypt with the new key.

Rotation does the last two for you as long as the *current* key can still decrypt
the existing secret.

## Health and compatibility

| Endpoint | Use |
|---|---|
| `GET /alive` | liveness; also reports the process start time and build SHA |
| `GET /version` | version, build, and the compatibility matrix — including the Vaultwarden version it can *actually* see (`match` / `newer` / `older` / `unreachable`) |

Point a liveness probe at `/alive` and a dashboard at `/version`. A `status` of
`newer` means Vaultwarden moved ahead of what CI covers: read
[COMPATIBILITY.md](../COMPATIBILITY.md) before trusting passwordless login.

## Backup and recovery

1. Back up `DATABASE_PATH` and `RSA_PRIVATE_KEY_FILE` (and the public key).
2. To restore: put both back at their configured paths and start the proxy — it
   recovers the wrapping secret from the database with the RSA key on boot.
3. User keys are readable immediately; nothing else has to be re-enrolled.

Restore order matters only in the sense that the RSA key must be the one the
database was written with. A mismatched key starts fine and fails at the first
`GET /user-keys`.

## Trust model in one paragraph

Passwordless means the server holds the keys: the operator can, in principle,
decrypt any user's vault. That is the trade-off for SSO-only organisations. The
full statement — what is protected, what is unrecoverable, how to report a
vulnerability — is in [SECURITY.md](../SECURITY.md).

Hardening that is not optional:

- TLS everywhere; never expose the proxy over plain HTTP.
- The RSA private key is the crown jewel — restrictive permissions, off-box
  backup, secrets manager.
- The database contains every user's key, encrypted: treat it as sensitive data.
- One replica. SQLite has no concurrent writers.