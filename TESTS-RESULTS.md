# Test results — trusted devices (2FA "remember this device")

Scope: the commit on this branch (`feat/trusted-device`). Everything below was executed on the code in
this branch; nothing here is projected or assumed.

## Unit tests

`cargo test --lib` — **78 passed, 0 failed** (21.2 s) on this branch, and **86 passed, 0 failed** on the
deployment lineage, which also carries the admin-panel tests. Eight of them are new and cover the
trusted-device surface:

| test | what it pins down |
|---|---|
| `trusted_device::tests::injection_candidate_accepts_an_sso_login` | an SSO callback with a device is a candidate |
| `trusted_device::tests::injection_candidate_ignores_other_grants` | `refresh_token` (and any non-SSO grant) is left alone |
| `trusted_device::tests::injection_candidate_leaves_a_client_token_alone` | a request that already carries `TwoFactorToken` is never rewritten; a blank one is |
| `trusted_device::tests::injection_candidate_needs_a_device` | no `deviceIdentifier`, no injection |
| `trusted_device::tests::filling_the_token_keeps_the_rest_of_the_request` | `TwoFactorToken` + `TwoFactorProvider=5` are added and the rest of the body survives |
| `trusted_device::tests::hash_is_stable_and_distinct` | the stored hash is stable, device-specific, and does not contain the secret |
| `trusted_device::tests::cookie_value_finds_only_our_cookie` | `VWML_TRUSTED_DEVICE` is parsed out of a cookie header, empty values ignored |
| `trusted_device::tests::a_remember_token_from_another_issuer_is_not_ours` | a token that is not signed by Vaultwarden for this domain is refused |

Also updated: the integration tests that build a `Config` literal (`tests/auto_sso.rs` and
`tests/integration_tests.rs`, plus `tests/admin_access.rs` on the deployment lineage) gained the new
`trusted_device_days` field. Without that the test crates do not compile — `cargo test --lib` alone would
not have caught it.

## Static checks

`cargo check --all --all-targets` — **0 errors, 0 warnings** (lib, bin, all test targets).

## CI

| PR | run | result |
|---|---|---|
| #2 — provisioning reconnect (basis for this branch) | [48314330626](https://github.com/antoniolago/vaultwarden-masterless/actions/runs/48314330626) | ✅ `unit-tests`, `docker-build-e2e`, `smoke`, `docker-build` (amd64 + arm64), `e2e-tests (1)`, `e2e-tests (2)` |
| #3 — trusted devices (this branch) | [48324680304](https://github.com/antoniolago/vaultwarden-masterless/actions/runs/48324680304) | see the PR checks for the current state |

`docker-publish`, `helm-lint` and `helm-publish` only run on tags, so they are skipped on pull requests.

## End-to-end verification of the trusted-device path

This one needs a real stack — Vaultwarden with a database the proxy can read, plus an account with a
second factor enrolled. The steps, and what to look for:

1. Log in through SSO and complete the second factor with **"remember this device"** ticked.
   - Vaultwarden: `POST /identity/connect/token` answers with a `TwoFactorToken`.
   - Proxy log: `trusted device: bound device <uuid> for <ttl>s`.
   - Proxy SQLite: a row appears in `trusted_devices` (hash, device UUID, expiry). The cookie
     `VWML_TRUSTED_DEVICE` is set `HttpOnly`, `SameSite=Lax`.
2. Reload the vault (F5) and open a new tab.
   - The vault opens **without** a second-factor prompt.
   - Vaultwarden log: **no** `2FA token not provided` for those logins.
   - Proxy log: `trusted device: completed the 2FA step for device <uuid> from the stored remember token`.
3. Remove the second factor in Vaultwarden (or change it).
   - Vaultwarden clears `devices.twofactor_remember`.
   - Next login is challenged again; the proxy drops the cookie and the `trusted_devices` row.

## Status: the end-to-end skip does not work yet (found by the demo stack, 2026-12-09)

The feature was exercised against a real stack (Keycloak 26.3.4 + Vaultwarden 1.37.5 + this proxy,
all in one podman pod, web vault 2026.10.1, a throwaway account with TOTP enabled). What works:

* the checkbox does reach Vaultwarden — `devices.twofactor_remember` gets its 30-day JWT;
* the proxy binds a device cookie on that login — `trusted device: bound device <uuid> for 2592000s`
  and a row in `trusted_devices`;
* the token request is form-encoded, which the module now parses (it used to assume JSON — the demo
  caught that too).

What does not work: the next SSO login still gets a 2FA challenge. Two independent reasons, both
visible in the proxy's debug log:

```
trusted device: no device cookie for this login (cookies=["VW_ML_SSO_ATTEMPT"] has_code=true)
trusted device: bind_code state=... code_len=110 bound=false
```

1. **The web vault's token POST does not carry our cookie.** It does send the proxy's own
   `VW_ML_SSO_ATTEMPT` cookie, so the request is not credential-less — `VWML_TRUSTED_DEVICE`
   specifically is not attached, even though it is in the browser's jar. Until that is understood (or
   the credential is delivered some other way) the cookie cannot prove anything on that request.
2. **The OAuth code does not bridge the two requests** as hoped: the code the app posts is minted by
   Vaultwarden in the redirect that follows the IdP callback, and the binding recorded at
   `/identity/connect/authorize` was not found when that code arrived (`bound=false`) — the
   `state` seen at the callback is not the one the authorize navigation used.

Consequences: no `TwoFactorToken` is ever injected, so PR #3 must not be merged as "2FA remembers the
device", and the login GIF cannot be filmed — a recording would show the prompt coming back, which is
exactly the bug. The options are a design decision, not a code fix:

* deliver the device credential on a request the web vault *does* send cookies with (needs a second
  look at what the client attaches where), or
* accept the client-supplied `deviceIdentifier` as the binding (the "knows a device UUID" weakening
  this design was built to avoid), or
* put MFA in the identity provider, where "remember this device" already works.

## Filmed evidence (GIF)

**Not recorded, and it cannot be until the status above changes.** The repository's recorder (`e2e-tests/record-login-gif.sh`) films a single SSO
login: it runs Keycloak and Vaultwarden in containers and the proxy as a **host process**, so it needs a
host that can build and execute a binary for the same platform as the containers (Linux/WSL). It also has
no second-factor scenario: enrolling TOTP for the throwaway account and filming "prompt once, then a
reload that goes straight in" is new work.

Two ways to get it, both of which produce a real recording of this code:

- extend the recorder with a `--mfa` scenario (enrol TOTP, login with the code and the checkbox, then
  reload twice) and run it where the stack can run — Linux/WSL, or the CI runner that already runs the
  compose stack — committing the resulting `docs/assets/trusted-device-login.gif`;
- run it against a lab instance of this build and record the browser.

Faking it (a mock-up, a video of a different build) would be worse than not having it: the whole point of
the GIF is to show this code refusing to ask for the second factor when it should not.
