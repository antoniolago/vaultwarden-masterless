# "Remember this device" on SSO logins

> **Status: investigated, not solved.** The endpoint below works and is tested, but on
> web vault 2026.10.1 the client does not perform its remember-token lookup on the SSO
> code exchange, so handing it the account email changes nothing a user can feel.
> `SSO_EMAIL_HINT` defaults to **off** for that reason and the pull request is a draft.
> `TESTS-RESULTS.md` records the run, the captured token request and what it rules out.
> The rest of this page describes the mechanism and what it would take to finish it.

Vaultwarden's **"Remember this device for 30 days"** checkbox does not work when the
web vault logs in through SSO. This page explains why, and what this proxy does
about it — which is to give the page one fact it is missing, not to grant access.

## Why the checkbox is decorative on SSO

The remember token is a JWT that Vaultwarden stores in
`devices.twofactor_remember`. It is validated like any other second factor: the
client has to present it, and the server checks the signature, the device UUID
and the account (`src/api/identity.rs`, `TwoFactorType::Remember`).

The web vault keeps its copy of that token in local storage, **keyed by account
email**:

```js
// TokenService
setTwoFactorToken(email, token)   // tokenDiskLocal: { "<email>": "<jwt>" }
getTwoFactorToken(email)          // record lookup by email
```

and the SSO login strategy only performs that lookup when it already knows the
email:

```js
// sso login strategy, web vault 2026.10.1
new TokenRequest(code, codeVerifier, redirectUrl,
                 await this.buildTwoFactor(input.twoFactor, input.email), device)

buildTwoFactor(explicit, email) {
  if (explicit != null) return explicit;
  if (email) { const token = await this.tokenService.getTwoFactorToken(email); ... }
}
```

An SSO login never asks for an email — the identity provider supplies the
identity — so `input.email` is empty, the lookup never happens, no
`two_factor_token` is sent, and Vaultwarden answers `2FA token not provided`.
That is upstream behaviour, and it was closed as a client-side limitation:
[dani-garcia/vaultwarden#7416](https://github.com/dani-garcia/vaultwarden/issues/7416)
(see also #6191 and the open pull request #7755, whose description states it
plainly: "the email entered before SSO helps the client find a saved 2FA remember
token for that account").

## What the proxy does

The web vault *accepts* the email as a route parameter:

```js
// SsoComponent.ngOnInit
this.email = params.email ?? await this.ssoLoginService.getSsoEmail();
```

So the fix is one query parameter. The auto-SSO bootstrap that this proxy already
injects into the web vault document now:

1. reads the device identifier the client will itself send as
   `deviceIdentifier` (local storage `global_applicationId_appId`);
2. asks the proxy, same origin, `GET /vwml/remember-hint?device=<uuid>`;
3. appends `&email=<address>` to the `#/sso` route when the answer is an email.

The page then finds **its own** token, presents it, and Vaultwarden validates it
exactly as it does for a password login. Nothing is injected into the request,
nothing is stored by the proxy, and no secret crosses the wire.

```text
browser                    proxy                       Vaultwarden
  │  GET /  (document)       │                            │
  │◀── script with data-hint │                            │
  │  GET /vwml/remember-hint?device=<uuid>                │
  │─────────────────────────▶│ SELECT u.email             │
  │                          │  FROM devices d            │
  │                          │  JOIN users u …            │
  │                          │ WHERE d.uuid=? AND         │
  │                          │   twofactor_remember <> '' │
  │◀──────── {"email": …} ───│                            │
  │  #/sso?identifier=…&email=…                          │
  │  POST /identity/connect/token  (two_factor_provider=5,│
  │  two_factor_token=<the token this browser stored>)    │
  │──────────────────────────────────────────────────────▶│ validates the JWT
```

## What it does not do

* **It cannot skip a factor.** The hint answers with an email address — never with
  the remember token. A browser that never completed 2FA has no token to present,
  sends nothing, and is challenged exactly as before. The failure mode is today's
  behaviour, not a bypass.
* **It does not weaken the device binding.** The token stays bound to its device
  UUID and account on the server; the client cannot use another device's token.
* **It does not enumerate accounts.** The lookup only answers for a device that
  already holds a live remember token, and only with that device's own account
  email. Devices without a token get `404`.

What it does expose: anyone who knows a device identifier *and* has it provisioned
with a live remember token learns the account email for that device. Treat device
identifiers as private (they are in every token request body, so keep request
bodies out of logs).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SSO_EMAIL_HINT` | `false` | Answer the hint and append `&email=` to the SSO route. Off by default: see the status note above. |

The lookup needs Vaultwarden's database, which `PROVISIONING_CONFIG` already
provides (`databaseUrl`). Without it the endpoint answers `404`, the page starts
SSO without an email, and logins behave exactly as before — no error, no delay.

## Verifying it

The end-to-end scenario lives in `e2e-tests/demo/03-remember-device.spec.ts`:
log in with SSO, complete TOTP with "remember" ticked, drop the vault session,
reload, and assert that the second login reaches `#/vault` without a second
factor. `TESTS-RESULTS.md` records the run that this branch was validated with.
