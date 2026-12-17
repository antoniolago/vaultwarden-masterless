# Test results — "remember this device for 30 days" on SSO logins

Scope: the `feat/sso-remember-device` branch (PR #4 rebased on `main`). Everything
below was executed on this tree; nothing here is projected or assumed.

## What was wrong

The web vault stores Vaultwarden's 30-day remember token in local storage keyed
by account email (`global_tokenDiskLocal_emailTwoFactorTokenRecord`), and the SSO
login strategy only calls `tokenService.getTwoFactorToken(email)` when the login
already knows the email. An identifier-based SSO login never asks for one, so the
token was stored but never presented, and Vaultwarden answered
`2FA token not provided`.

## The fix

The auto-SSO bootstrap asks the proxy which account the device belongs to
(`GET /vwml/remember-hint?device=<appId>`, answered from Vaultwarden's DB only
for a device that holds a live `devices.twofactor_remember`), then hands the page
that email **the way the app itself stores it**:

* `#/sso?identifier=…&email=…` (route parameter, read on the first hit), and
* `sessionStorage["global_ssoLogin_ssoEmail"] = JSON.stringify(email)` — the
  `ssoLogin` state definition lives in the web client's `disk` location, which
  on web is `window.sessionStorage` (`OBSERVABLE_DISK_STORAGE` in
  `core.module.ts`), and `WindowStorageService.save` JSON-stringifies every
  value.

The earlier draft wrote that key to `localStorage`, where the app never reads
it — that is why the hint was answered (`200 {"email": …}`) and the token POST
still had no `two_factor_token`.

What the proxy never does: return the token itself, or accept a remembered
device without the client presenting its own token. A browser without a token
is challenged exactly as before.

## Unit tests

`cargo test --all` — all green:

| Target | Result |
|---|---|
| `src/lib.rs` unit tests | 73 passed, 0 failed |
| `tests/auto_sso.rs` | 4 passed, 0 failed |
| `tests/encstring_sdk_compat.rs` | 3 passed, 0 failed |
| `tests/integration_tests.rs` | 23 passed, 0 failed |
| `tests/provisioning_sqlite.rs` | 6 passed, 0 failed |
| `tests/provisioning_live.rs` | ignored (needs live Vaultwarden) |

`autologin::tests::the_account_hint_never_blocks_the_login` now pins the
`sessionStorage` write (with `JSON.stringify`) and the bounded 1.2 s hint lookup.

## End to end (real stack, real browser)

Stack: Vaultwarden `1.37.5` (bundled web vault `2026.10.1`) + Keycloak `26.3.4`
+ masterless built from this branch, `SSO_ONLY=true`, `AUTO_SSO_ENABLED=true`,
`SSO_EMAIL_HINT=true`, `VW_DATABASE_URL` pointing at Vaultwarden's DB. Account
`test@yopmail.com` with TOTP enrolled (secret
`JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP`). Scenario
`e2e-tests/demo/03-remember-device.spec.ts` (now a normal, non-`fixme` test):

```
[demo] token POST: …twoFactorToken=381222&twoFactorProvider=0&twoFactorRemember=1&grant_type=authorization_code…
[demo] remember-token storage: global_tokenDiskLocal_emailTwoFactorTokenRecord: test@yopmail.com (len 614)
[demo] hint request: https://127.0.0.1:18443/vwml/remember-hint?device=6cf1cf2e-…
[demo] hint response: 200 {"email":"test@yopmail.com"}
[demo] token POST: …deviceIdentifier=6cf1cf2e-…&twoFactorToken=eyJ0eX…(JWT)…&grant_type=authorization_code…
[demo] url after reload: https://127.0.0.1:18443/#/vault
[demo] reload with the remembered device: vault
[demo] token POST: …grant_type=authorization_code…   (control: local token deleted)
[demo] reload without the token: challenged
 ✓  1 demo/03-remember-device.spec.ts › remembered device (30.8s)
```

What each beat proves:

1. The `remember` checkbox writes the remember token (`devices.twofactor_remember`
   in Vaultwarden; the client's 614-byte copy in `localStorage`).
2. After dropping the app session (F5-equivalent), the browser is sent through
   the IdP again; the hint answers the account email, the client looks up its own
   token, sends `twoFactorToken=<JWT>` with the `authorization_code` exchange,
   and Vaultwarden issues tokens without a second-factor challenge.
3. With the browser's own token deleted (same hint answered, same device), the
   login is challenged again — the hint alone cannot skip a factor.

The Vaultwarden log shows the difference: `2FA token not provided` on the very
first (pre-enrolment) login and on the control, and no such error on the
remembered login.

## Not covered here

- Native clients (desktop/extension/CLI): the remember token is stored by the web
  vault only; this fix targets the web vault SSO entry, which is the shared login
  surface for `SSO_ONLY=true`. The hint endpoint only answers for devices with a
  live Vaultwarden remember token.
- The GIF: `e2e-tests/record-login-gif.sh --mfa` drives this same scenario
  (seeds the account, enrols TOTP in the throwaway stack, films
  `03-remember-device.spec.ts`) and wrote `docs/assets/trusted-device-login.gif`
  (3.8 MB, 900 px, 12 fps) on the run recorded here.
