# Test results

What was run, on a real stack, and what came out. Every line below is a command that
can be repeated; nothing here is inferred.

## Environment

| Piece | Version |
|---|---|
| Proxy | this branch, `cargo build` (debug) inside `rust:1.89` |
| Vaultwarden | `docker.io/vaultwarden/server:1.37.5`, PostgreSQL-less (SQLite), `SSO_ENABLED=true`, `SSO_ONLY=true` |
| Web vault | 2026.10.1 (bundled with the image) |
| Identity provider | Keycloak 26.3.4, realm `test`, client `warden` |
| Browser | Chromium via Playwright 1.65.2, one context per run |
| Account | `test@yopmail.com`, TOTP `JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP` |

The stack is the one `e2e-tests/record-login-gif.sh` describes, driven through podman
(it shares one pod, so the proxy, Vaultwarden and Keycloak see each other on
`127.0.0.1`).

## Unit tests

```
cargo test --lib
test result: ok. 73 passed; 0 failed
```

New in this branch: `remember_hint::accepts_a_device_identifier`,
`remember_hint::refuses_anything_that_cannot_be_a_device`,
`autologin::the_account_hint_never_blocks_the_login`.

## End to end: what works

Scenario `e2e-tests/demo/03-remember-device.spec.ts`:

1. SSO login, second factor with **"don't ask again on this device"** ticked;
2. drop the vault session, keep the browser;
3. reload.

**Step 1 passes, and the remember token really exists.** Vaultwarden wrote the row
(`/vwml/remember-hint` answers for that device) and the web vault stored its copy:

```
[demo] remember-token storage: global_tokenDiskLocal_emailTwoFactorTokenRecord:
       test@yopmail.com (len 614)
```

**The proxy's half works.** The page asks, the proxy resolves the account and answers:

```
[demo] hint request:  https://127.0.0.1:18443/vwml/remember-hint?device=7eaaf25a-…
[demo] hint response: 200 {"email":"test@yopmail.com"}
```

## End to end: what does not work

**Step 3 still gets a challenge.** The reason is precise: the token request the web
vault sends carries no second-factor fields at all — captured from the browser, with
the token itself masked:

```
[demo] token POST: scope=api%20offline_access&client_id=web&deviceType=14
       &deviceIdentifier=7eaaf25a-…&deviceName=unknown
       &grant_type=authorization_code&code=…&code_verifier=…
```

No `two_factor_provider`, no `two_factor_token`. So `buildTwoFactor()` in the SSO
login strategy never found the stored token, and Vaultwarden answered
`2FA token not provided` and routed to `#/2fa?identifier=…&sso=true`.

The email was delivered three different ways, and all three produced the same body:

| Attempt | Result |
|---|---|
| `#/sso?identifier=…&email=…` (route parameter, what the client itself reads in `ngOnInit`) | token POST unchanged |
| `global_sso_ssoEmail` in local storage, JSON-encoded | `sso state keys: global_sso_ssoEmail="test@yopmail.com"` → token POST unchanged |
| `global_ssoLogin_ssoEmail` in local storage, verbatim | `sso state keys: global_ssoLogin_ssoEmail=test@yopmail.com` → token POST unchanged |

(An earlier run also failed with the raw value quoted — that is why both spellings of
the key and both encodings were tried.)

What this rules out, since each was observed rather than assumed:

* the remember token **is** created (DB row + 614-byte client copy, keyed by the
  account email the proxy answers with);
* the proxy **does** answer with the right account;
* the failure is not a wrong account, a missing device identifier or a stale row;
* the client simply does not perform the remember lookup on the SSO **code**
  exchange, with this web vault build, through any hook a reverse proxy can reach
  (route parameters and the state keys it reads are not consumed on that path).

## Status

`SSO_EMAIL_HINT` therefore defaults to **off**: the endpoint and the lookup are
correct and covered by tests, but enabling it changes nothing a user can feel, and a
flag that promises a skip it cannot deliver is worse than no flag.

The checkbox remains decorative on SSO, exactly as upstream closed it
(dani-garcia/vaultwarden#7416). The paths that remain are in the pull request: keep an
email field in the entry flow and let the user type it once per device, or move the
second factor to the identity provider.
