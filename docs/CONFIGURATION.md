# Configuration reference

Every option is also in [`.env.template`](../.env.template), which is the file to
copy. This page explains what each one decides.

| Variable | Description | Default |
|---|---|---|
| `VAULTWARDEN_URL` | Internal URL of your Vaultwarden instance | *required* |
| `VAULTWARDEN_RSA_PUBLIC_KEY_FILE` | Vaultwarden's RSA public key (JWT verification) | *required* |
| `USER_KEYS_URL` | Public URL of `/user-keys`. The proxy strips the suffix before injecting it into client responses. Empty = passwordless flags are not injected | *(empty)* |
| `HOST` | Bind address | `127.0.0.1` |
| `PORT` | Bind port | `8484` |
| `DATABASE_PATH` | SQLite database file | `./data/masterless.sqlite` |
| `RSA_PRIVATE_KEY_FILE` | Private key that unwraps the stored vault keys | `./data/rsa_private.pem` |
| `RSA_PUBLIC_KEY_FILE` | Matching public key | `./data/rsa_public.pem` |
| `PROXY_ENABLED` | Reverse-proxy mode | `true` |
| `ROTATION_INTERVAL_HOURS` | Re-wrap every stored vault key every N hours (`0` = off) | `0` |
| `AUTO_SSO_ENABLED` | Send the web vault entry point straight into `/#/sso?identifier=…`; with `SSO_ONLY=true` the Vaultwarden login screen never appears | `false` |
| `AUTO_SSO_IDENTIFIER` | Identifier used by that redirect | `vaultwarden` |
| `SSO_EMAIL_HINT` | Tell the page which account it is logging in, so the client reuses the "remember this device" token it already holds. See [SSO_REMEMBER_DEVICE.md](./SSO_REMEMBER_DEVICE.md) | `true` |
| `MAX_REQUEST_BODY_BYTES` | Hard cap on a buffered request body in bytes. Token and key-enrollment endpoints are capped at 1 MiB separately; requests over the cap get `413`. Raise it if you upload larger attachments to Vaultwarden. | `16777216` (16 MiB) |
| `VW_DATABASE_URL` | Vaultwarden's database (`sqlite:` path or `postgres://`). Used for the remember hint and to verify that `/user-keys` tokens still reference an active `devices` row and the user's current `security_stamp` (same revocation rule as Vaultwarden's own API). Falls back to `PROVISIONING_CONFIG.databaseUrl` | *(empty)* |
| `PROVISIONING_CONFIG` | JSON: IdP group → organisation / collection mapping. See [AUTO_SSO_AND_GROUP_PROVISIONING.md](./AUTO_SSO_AND_GROUP_PROVISIONING.md) | *(empty — disabled)* |
| `DOMAIN` | Public URL, used by the auto-SSO cookie and by `/version` | *(empty)* |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | Serve HTTPS directly instead of behind a terminator | *(empty — plain HTTP)* |
| `LOG_LEVEL` | `trace` / `debug` / `info` / `warn` / `error` | `info` |
| `COMPAT_VW_VERSION` | Vaultwarden version covered by CI, reported by `/version` | `1.37.5` |
| `COMPAT_KC_VERSION` | Tested Keycloak version, reported by `/version` | `26.3.4` |
| `COMPAT_CLIENTS` | JSON of tested client versions, reported by `/version` | see `.env.template` |
| `COMPAT_STATUS_URL` | Where `/version` points for the full matrix | `COMPATIBILITY.md` |
| `COMPAT_LAST_TESTED` | ISO date of the last compatibility run | see `.env.template` |

## Where each option is read

- `config.rs` builds the `Config` struct from the environment (`.env` is loaded
  by `dotenvy`, so a local run needs nothing exported).
- `proxy.rs` turns `USER_KEYS_URL` into the injected `KeyConnectorOption` base
  URL. Forgetting it is the single most common "it runs but nothing is
  passwordless" cause.
- `autologin.rs` uses `DOMAIN`, `AUTO_SSO_ENABLED` and `AUTO_SSO_IDENTIFIER`, and
  embeds `SSO_EMAIL_HINT` as the `/vwml/remember-hint` lookup that lets an SSO
  login reuse the remember token stored by the browser.
- `provisioning.rs` parses `PROVISIONING_CONFIG` on `/api/sync`.

## Production values worth pinning

| Variable | Recommended |
|---|---|
| `LOG_LEVEL` | `info` or `warn` |
| `ROTATION_INTERVAL_HOURS` | `720` (30 days) or `168` (weekly) |
| `PROXY_ENABLED` | `true` |
| `USER_KEYS_URL` | your public HTTPS URL + `/user-keys` |

Key rotation, backups and the trust model: [OPERATIONS.md](./OPERATIONS.md) and
[SECURITY.md](../SECURITY.md).