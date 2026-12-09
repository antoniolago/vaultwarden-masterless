# Trusted devices — 2FA "remember this device for 30 days"

With `SSO_ONLY=true` the checkbox on Vaultwarden's two-step screen had no effect: every reload and
every new tab asked for the second factor again. This page describes what the proxy does about it,
how the trust is bound, and how to revoke it.

## Why the client cannot do it alone

Vaultwarden implements the checkbox as a 30-day JWT in `devices.twofactor_remember`. It hands the
token to the client in the login response and expects it back as `TwoFactorToken` with
`TwoFactorProvider = 5` (Remember) on the next login.

Bitwarden's web vault only looks that token up **when it knows the account email** —
`buildTwoFactor(twoFactor, email)` reads `tokenService.getTwoFactorToken(email)` and skips the
lookup when `email` is empty. In an identifier-based SSO flow (`#/sso?identifier=…`) nobody types
an email, so the token is stored on every tick and never presented. Worse, on the challenge the
client runs `clearTwoFactorToken` and wipes the copy it had.

## What the proxy does

1. **Binds the device only when a second factor was actually proved.** A successful
   `POST /identity/connect/token` whose response carries a `TwoFactorToken` is the only moment this
   happens. The proxy sets `VWML_TRUSTED_DEVICE`: 32 random bytes, `HttpOnly`, `SameSite=Lax`,
   `Secure` on HTTPS, `Path=/`, `Max-Age` = `min(TRUSTED_DEVICE_DAYS, token exp)`.
2. **Stores only the hash** (SHA-256) in the `trusted_devices` table of the masterless SQLite,
   bound to the Vaultwarden device UUID that completed the second factor. A copy of the database
   does not hand out trust.
3. **Fills the gap on the next SSO login.** On `POST /identity/connect/token` with
   `grant_type=authorization_code` and no `TwoFactorToken`, the proxy looks up the cookie, requires
   it to be bound to the `deviceIdentifier` the request names, reads
   `devices.twofactor_remember` for that device, verifies the JWT (Vaultwarden's own RSA key,
   issuer `<DOMAIN>|2faremember`, `sub` = device, `user_uuid` = account, not expired) and only then
   adds `TwoFactorToken` + `TwoFactorProvider=5` to the request.
4. **Forgets it when it stops being true.** If Vaultwarden rejects the filled-in token, or the row
   is gone, the cookie is expired and the record deleted.

## Why not just trust the device identifier

`deviceIdentifier` is client-supplied. Accepting it alone would reduce the second factor to "knows
a device UUID". The cookie is a secret that only the browser that passed the second factor holds,
and the row in Vaultwarden is the authority on whether the user still has 2FA at all — Vaultwarden
clears `twofactor_remember` whenever the second-factor set changes, so revocation is automatic.

## Requirements

| | |
|---|---|
| `TRUSTED_DEVICE_DAYS` | Days the proxy honours a trusted device (default `30`, `0` disables the feature) |
| `TRUSTED_DEVICE_DATABASE_URL` | Vaultwarden's own database, where `devices.twofactor_remember` lives. Optional: it defaults to `PROVISIONING_CONFIG.databaseUrl`, so a deployment that already provisions does not configure it twice. Without either URL the proxy logs a warning and the feature stays off. |
| `DOMAIN` | Required: the remember token's issuer is `<DOMAIN>\|2faremember` |
| Vaultwarden | `TWO_FACTOR_REMEMBER_DAYS` should be at least `TRUSTED_DEVICE_DAYS`; the proxy never exceeds the token's own expiry |

## Revoking trust

- **A single browser:** delete its row in `trusted_devices` (keyed by the token hash) — or let it
  expire.
- **Every browser at once:** `TRUSTED_DEVICE_DAYS=0` and restart, or `DELETE FROM trusted_devices;`
  in the masterless SQLite.
- **Through Vaultwarden:** any change to the account's second factors clears
  `devices.twofactor_remember`, and the proxy can no longer fill anything in; the next login is
  challenged and the cookie is dropped.

## Limits

- Only SSO logins through this proxy. A request that already carries a `TwoFactorToken` is never
  modified — when a client can send its own token, it wins.
- It does not replace the identity provider. MFA at the IdP still happens first; this only stops
  the vault from asking a second time on a device that already answered.
- A user who ticks the box on a shared browser has, by definition, trusted that browser. The cookie
  is scoped to the device UUID Vaultwarden created for it.
