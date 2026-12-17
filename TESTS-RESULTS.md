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
`SSO_EMAIL_HINT=true`, `VW_DATABASE_URL` pointing at Vaultwarden's DB, Mailpit as
SMTP sink. Scenario `e2e-tests/demo/03-remember-device.spec.ts`, driven by
`record-login-gif.sh --mfa`, passes end to end (50.2 s):

```
[demo] authenticator MFA enabled through the settings UI
[demo] hint request: …/vwml/remember-hint?device=9da27e20-…      (no token yet)
[demo] hint response: 404
[demo] after F5 with MFA enabled: two-step screen
[demo] token POST: …twoFactorToken=034116&twoFactorProvider=0&twoFactorRemember=1&grant_type=authorization_code…
[demo] dropped 3 localStorage keys (remember token kept)
[demo] reload with the remembered device: vault
[demo] hint request: …/vwml/remember-hint?device=9da27e20-…
[demo] hint response: 200 {"email":"test@yopmail.com"}
[demo] token POST: …twoFactorToken=eyJ0eX…(JWT)…&grant_type=authorization_code…
[demo] remember-hint: 404 | 200 {"email":"test@yopmail.com"}
 ✓  1 demo/03-remember-device.spec.ts › mfa login and remembered device (49.7s)
```

What each beat proves:

1. **Enabling MFA works via the UI.** For a Key Connector (passwordless) account
   Vaultwarden requires user verification by email code; the settings dialog
   sends it, Mailpit captures it, and the authenticator secret is read from the
   dialog and confirmed with a TOTP code.
2. After dropping the app session and pressing F5, the SSO login stops at the
   two-step screen; with the TOTP code + “remember this device” ticked, the token
   request carries `twoFactorToken=<TOTP>&twoFactorProvider=0&twoFactorRemember=1`
   and Vaultwarden stores `devices.twofactor_remember` (the client keeps its
   copy in `localStorage`).
3. After a second F5 with the app session dropped (device identity and remember
   token kept), the hint answers the account email, the client looks up its own
   token, sends `twoFactorToken=<JWT>` with the `authorization_code` exchange,
   and Vaultwarden issues tokens without a second-factor challenge. The
   credential created before the F5 is opened and its password revealed.
4. Without a remember token the hint answers `404` (step 1) and the login is
   challenged — the hint never carries a token and cannot skip a factor.

## Not covered here

- Native clients (desktop/extension/CLI): the remember token is stored by the web
  vault only; this fix targets the web vault SSO entry, which is the shared login
  surface for `SSO_ONLY=true`. The hint endpoint only answers for devices with a
  live Vaultwarden remember token.
- The GIFs: `e2e-tests/record-login-gif.sh` films `docs/assets/login.gif`
  (SSO → create a credential → F5 → read it), and `--mfa` films
  `docs/assets/mfa-login.gif`, where `03-remember-device.spec.ts` enables
  Authenticator-app MFA through the real settings UI (the email verification
  code comes from Mailpit — Vaultwarden requires email user-verification for a
  Key Connector account), logs in with TOTP + “remember this device”, creates a
  credential, presses F5 again (no second-factor prompt; the remember hint
  answers 200) and reveals the password. Overlays are only the cursor and the
  keycap shown when a key is pressed (e.g. `F5`); no caption text.
