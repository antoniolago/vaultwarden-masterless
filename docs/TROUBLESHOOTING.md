# Troubleshooting

## Email verification

> "You need to verify your email with your provider before you can log in"

Vaultwarden's SSO flow (`src/api/identity.rs:244-258`) checks the
`email_verified` claim. Two different situations, two different fixes:

| `email_verified` claim | Vaultwarden behaviour | Fix |
|---|---|---|
| `None` (missing) | Blocked unless `SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION=true` | set the variable |
| `Some(false)` | **Always blocked** — no variable bypasses it | make the provider emit `true` |

### Pocket-ID

Pocket-ID does not put `email_verified` in its OIDC tokens by default. Add a
custom claim:

1. `https://id.lag0.com.br/admin/users` → the user → **Custom Claims** → Add
2. Key `email_verified`, value `true`
3. Save and restart Pocket-ID

Or straight into SQLite:

```sql
INSERT INTO custom_claims (id, created_at, key, value, user_id)
VALUES ('<uuid>', <unix_ts>, 'email_verified', 'true', '<user_uuid>');
```

### Other providers

If the claim is missing from the ID token/userinfo, set
`SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION=true`. If it is explicitly `false`, only a
claim mapping in the provider (`email_verified = true`) will help.

## The mobile app logs itself out on every restart

Expected without a device-local unlock mechanism — see
[MOBILE_CLIENTS.md](./MOBILE_CLIENTS.md). Enable PIN/biometrics and set the vault
timeout action to *Lock*.

## Login loops, or the client returns to `/#/login` after SSO

A `302` on `/` destroys the delegated flow, because the URL fragment carries
`state` and the PKCE challenge. Entry logic must be a script inside the document,
not a redirect at the HTTP layer. `AUTO_SSO_ENABLED` already does it that way; a
custom reverse-proxy rule that rewrites `/` will reproduce the bug.

## "It runs, but nothing is passwordless"

`USER_KEYS_URL` is empty or unreachable from the browser. The proxy logs the
injected base URL at startup; a client that cannot reach `<USER_KEYS_URL>` gets
`usesKeyConnector: false` behaviour. `curl <USER_KEYS_URL>` with the client's
Bearer token is the fastest check (`401` is the healthy answer without one).

## Key Connector enrolment never completes

See [DEBUG_KEY_CONNECTOR.md](./DEBUG_KEY_CONNECTOR.md) for the exact request
sequence and what each response must contain, and
[TEST_ACCOUNT_KEY_HANDLER.md](./TEST_ACCOUNT_KEY_HANDLER.md) for the account/key
handler test account.

## Items created before the switch are undecryptable

They are encrypted under the old key and there is no migration: passwordless
accounts use a different key hierarchy. Start with a fresh instance and import —
this is why [EXPERIMENTAL.md](./EXPERIMENTAL.md) says to use a throwaway vault.

## Proxy starts, then exits with "Cannot read RSA private key"

The key files are not where `RSA_PRIVATE_KEY_FILE` / `RSA_PUBLIC_KEY_FILE` point.
With containers, a bind mount can arrive empty when the daemon resolves the path
in its own filesystem (docker-in-docker); a named volume or `docker cp` avoids it.

## Reproducing a login failure from the recorder

`e2e-tests/record-login-gif.sh --keep` leaves Keycloak, Vaultwarden and the proxy
running with their logs in `e2e-tests/.demo-run/`, which is the same stack CI
uses minus the compose lifecycle.