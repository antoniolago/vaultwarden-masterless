# Auto-SSO entry and group-driven organisation provisioning

Two features that remove the last manual steps in front of a masterless
Vaultwarden:

1. **Auto-SSO** — opening the web vault logs the user in through the IdP with no
   click, no email field, no master password.
2. **Group-driven org/collections** — the IdP groups of a user create (and keep
   in sync) a Vaultwarden organisation, its groups, and the collections those
   groups can access, all declared in the configuration.

Both are implemented in the proxy. Vaultwarden itself stays unmodified — with the
one exception that group-granted collection access is only evaluated when
`ORG_GROUPS_ENABLED=true` (the chart sets it automatically when provisioning is
configured).

---

## 1. Auto-SSO

### What the web vault already supports

The Bitwarden web vault ships an SSO entry point meant for exactly this:

```ts
// libs/auth/src/angular/sso/sso.component.ts — ngOnInit()
// Detect if we have landed here with an SSO identifier in the URL.
// This is used by integrations that want to "short-circuit" the login to send
// users directly to their IdP to simulate IdP-initiated SSO, so we submit
// automatically.
if (qParams.identifier != null) {
  this.identifierFormControl.setValue(qParams.identifier);
  this.loggingIn = true;
  await this.submit();
  return;
}
```

So the proxy only has to answer the document request with a redirect to
`/#/sso?identifier=<id>`. The SPA then:

1. calls `POST /api/organizations/domain/sso/prevalidate`,
2. generates its **own** PKCE verifier/challenge and state,
3. stores state/verifier in local storage,
4. redirects to `/identity/connect/authorize`,
5. after the IdP callback, exchanges the code and lands in the vault.

That is why this implementation is small and version-tolerant: the proxy does
not mint tokens, does not inject a code verifier, and does not touch the client's
storage. With an IdP session already open (Pocket ID, Keycloak SSO cookie) the
whole round-trip is invisible.

### How the proxy applies it: a bootstrap in the document

The decision cannot be a `302` on `/`. The Bitwarden **desktop app, browser
extension and CLI** delegate their SSO to this same web page: they build
`<webVault>/#/sso?clientId=<type>&redirectUri=<uri>&state=<state>&codeChallenge=<challenge>`
(`buildSsoUrl` in `libs/common/src/auth/sso-login`) and open it in a browser. A
redirect from the proxy would rewrite that URL to `/#/sso?identifier=…` and throw
away the client's `state` and `codeChallenge` — the flow would never come back to
the app.

The hash is readable only in the browser, so the proxy **injects a bootstrap into
the document** instead (`GET /` and `GET /index.html` with `Accept: text/html`
are the only requests touched):

```
GET / ──► 200 (the real web vault document, plus)
          <script id="vwml-autologin" data-identifier="lag0" data-redirect="1"> … </script>
          Set-Cookie: VW_ML_SSO_ATTEMPT=1
```

What the script does, in the page:

| `location.hash` | Action |
|---|---|
| empty, `#/`, `#/login` and `data-redirect="1"` | `location.hash = "#/sso?identifier=<id>"` — zero-click web entry |
| `#/sso…` **without** `identifier=` | append `&identifier=<id>` — a desktop/extension/CLI delegation, whose form then submits itself |
| `#/sso…` with `identifier=` | nothing (already complete) |
| `#/sso-callback…` | nothing (never hijack the IdP callback) |
| anything else, or `data-redirect="0"` | nothing |

Because the client's own query parameters survive, Vaultwarden's authorize
endpoint sees the real `client_id` (`desktop`, `mobile`, `cli`, `browser`) and
returns the code to `bitwarden://sso-callback` / `http://localhost:8065`. Measured
against `vaultwarden/server:1.37.5`: `authorize` → IdP → `oidc-signin` → `307
bitwarden://sso-callback?code=…&state=…` with no typing at all.

Loop safety is unchanged in spirit: the document that carries the auto-redirect
is the one that sets `VW_ML_SSO_ATTEMPT`, and only a request **without** that
marker and without `VW_ML_SESSION` gets `data-redirect="1"`. A failing IdP lands
on the normal login page instead of looping. The document is served
`Cache-Control: no-store` because the decision travels in it.

`#/login` is handled separately, and always: with `SSO_ONLY` that form cannot
authenticate anyone, so a reload (an expired session, a new tab) would otherwise
park the user in front of a password field that answers `SSO sign-in is required`.
The bootstrap sends `#/login` to the IdP even when `data-redirect="0"`, guarded by
a timestamp in `sessionStorage` — a second visit within 20 seconds means the IdP
just failed, and then the form is left alone instead of looping.

On a successful token exchange (`authorization_code`, `refresh_token` or
`password`) the proxy sets `VW_ML_SESSION` (30 days, HttpOnly, SameSite=Lax,
`Secure` on HTTPS) and clears the attempt marker. The session cookie is a *hint*,
not an authentication mechanism: every API call is still authenticated by the
Vaultwarden JWT — the cookie only decides whether the bootstrap starts SSO.

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AUTO_SSO_ENABLED` | `false` | Enable the bootstrap |
| `AUTO_SSO_IDENTIFIER` | `vaultwarden` | Value used as SSO `identifier` (and `domain_hint`) |

Chart:

```yaml
config:
  autoSsoEnabled: "true"
  autoSsoIdentifier: "lag0"
```

---

## 2. Group-driven organisation and collections

### The Vaultwarden model (and why this needs the database)

Measured against Vaultwarden 1.37.5 (`src/api/core/organizations.rs`,
`src/db/models/organization.rs`):

* **Organisation membership carries `akey`** — the organisation key encrypted
  with the member's public key. `Membership::new` starts with an empty `akey`,
  and only `confirm_invite_impl` fills it, with a value computed by a **client**
  that holds the organisation key. There is no HTTP API that adds a member with a
  usable key.
* **There is no organisation-creation endpoint for automation.** The admin API
  only lists and deletes organisations; `POST /api/accounts/organizations` is the
  logged-in client's route.
* **Groups exist but are off by default.** `ORG_GROUPS_ENABLED` gates group
  handling; with it off, group-granted collections do not appear in `/api/sync`.
  Verified against a real instance: same rows, `ORG_GROUPS_ENABLED=false` →
  `collections: []`; `true` → the collection is served.
* **No SCIM.** Bitwarden's SCIM bridge is not implemented by Vaultwarden.

So provisioning is a **reconciler that writes the same rows Vaultwarden writes**,
using masterless's existing key custody for the one thing a server normally
cannot do: wrapping the organisation key for each member.

### What a reconcile does

Triggered from `/api/sync` (before the response is generated, so the first sync
after login already contains the organisation), throttled to once per user per
60 s, hard-capped at 5 s, and never allowed to fail the sync.

1. Read the user's IdP groups (`pocketid`, generic `http`, or `static`).
2. Intersect them with the **configured** groups — the config is the allow-list of
   groups that may exist in Vaultwarden.
3. Ensure the organisation row (`INSERT … ON CONFLICT DO NOTHING`).
4. Ensure the organisation key: 64 random bytes, sealed with masterless's wrapping
   secret (`org_keys` table in masterless's SQLite).
5. Ensure the membership: `status = Confirmed (2)`, `atype` owner or user, and
   `akey = "3." + base64(RSA-OAEP-SHA256(key, users.public_key))` — the
   Bitwarden `EncString` type 3, sealing the **raw 64 bytes** of the organisation
   key (never its base64 text: clients pass what they decapsulate to
   `SymmetricCryptoKey::try_from`, which only accepts 32 or 64 bytes). If the
   user has no public key yet (account created, no client uploaded keys), the
   membership is deferred to the next sync instead of being written
   half-working.
6. Ensure one `groups` row per configured group the user belongs to
   (`external_id` = group name) and the `groups_users` link.
7. Ensure one `collections` row per mapped collection (`external_id` = collection
   name) and the `collections_groups` row with the configured permission. The
   `collections.name` column is vault data, so it is written as an
   `AesCbc256_HmacSha256` (type 2) EncString sealed with the organisation key,
   serialised as `2.<base64 iv>|<base64 ciphertext>|<base64 hmac>` — three
   fields, IV first — with the HMAC covering `iv || ciphertext`. A plain name is
   served back to every client and shown as "[error: cannot decrypt]"; a value
   with the wrong shape is rejected as malformed. Rows found in either state are
   resealed on the next reconcile.
8. With `prune: true`, remove links to configured groups the user is no longer in.
   Collection permissions are group state and stay.

All identifiers are deterministic UUIDv5 (`org/<name>`, `group/<org>/<name>`,
`collection/<org>/<name>`, `member/<org>/<email>`), which is what makes repeated
reconciles idempotent.

### Permission mapping

| Config | `read_only` | `hide_passwords` | `manage` |
|---|---|---|---|
| `"read"` | true | false | false |
| `"write"` | false | false | false |
| `"manage"` | false | false | true |
| `{"access":"read","hidePasswords":true}` | true | true | false |

### Configuration

`PROVISIONING_CONFIG` is one JSON document (chart: `config.provisioningConfig`).
Invalid JSON or an unknown permission fails at startup, not on a login.

```json
{
  "enabled": true,
  "databaseUrl": "postgres://vaultwarden:...@vaultwarden-postgres:5432/vaultwarden",
  "organization": {
    "name": "Lag0",
    "billingEmail": "billing@lag0.com.br",
    "ownerEmail": "antonio@lag0.com.br"
  },
  "groups": {
    "admins": {
      "collections": {
        "infra": "manage",
        "apps": {"access": "write", "hidePasswords": true}
      }
    },
    "devs": {
      "collections": {"apps": "read"}
    }
  },
  "groupSource": {
    "kind": "pocketid",
    "url": "https://id.lag0.com.br",
    "apiKey": "..."
  },
  "prune": true
}
```



For Keycloak (a realm service account with `view-users`, as the Admin API
requires):

```json
"groupSource": {
  "kind": "keycloak",
  "url": "https://id.example.com",
  "realm": "example",
  "clientId": "provisioning",
  "clientSecret": "..."
}
```

`url` takes the server base; the `/realms/<realm>` suffix is accepted as well, so
the value can be copied straight from the SSO configuration.

### Keeping credentials out of the ConfigMap

`PROVISIONING_CONFIG` is rendered into the chart's ConfigMap, so a literal
`databaseUrl` (which carries the Vaultwarden database password) or an IdP
`apiKey`/`clientSecret` would be readable by anyone allowed to `get configmap`.

Every secret-looking value accepts `env:<NAME>` instead of a literal; the value is
then read from the process environment, which the chart fills from a Secret:

```json
{
  "databaseUrl": "env:PROVISIONING_DATABASE_URL",
  "groupSource": {
    "kind": "keycloak", "url": "https://id.example.com", "realm": "example",
    "clientId": "provisioning", "clientSecret": "env:PROVISIONING_IDP_CLIENT_SECRET"
  }
}
```

An unset variable resolves to the empty string, so a missing Secret fails the same
way an empty literal would instead of silently connecting somewhere else.

Group sources:

| `kind` | Behaviour |
|---|---|
| `pocketid` | `GET {url}/api/users` with `X-API-KEY`; reads `userGroups[].name` for the matching e-mail |
| `http` | `GET {url}?email=<email>` with an optional header; accepts `{"groups":[...]}` or a bare array |
| `keycloak` | `client_credentials` on the realm, then the Admin API: `GET {url}/admin/realms/{realm}/users?email=<email>&exact=true` and `GET .../users/{id}/groups`; reads each group's `name` (falling back to the last segment of `path`) |
| `static` | fixed `members: { "email": ["group"] }` map — tests and tiny deployments |

`databaseUrl` accepts `sqlite:///abs/path`, `sqlite:/path`, a bare path, or
`postgres://` / `postgresql://`. It must point at **Vaultwarden's** database, not
masterless's SQLite. For PostgreSQL the connection has no TLS (in-cluster); use a
`?sslmode=disable`-equivalent URL or a local service.

### Rollout checklist

1. Create a DB user that can read/write `organizations`, `users_organizations`,
   `groups`, `groups_users`, `collections`, `collections_groups` and read
   `users`. Least privilege: no DDL, no access to `ciphers`.
2. Put the JSON in a Secret (it contains the IdP API key) and reference it from
   the chart, or mount it as an env var:
   `PROVISIONING_CONFIG` (the chart renders it into the ConfigMap — use a chart
   overlay if the key must live in a Secret).
3. Keep `ORG_GROUPS_ENABLED=true` on Vaultwarden (the chart does this
   automatically when `config.provisioningConfig` is set).
4. Log in once; then verify with `GET /api/sync` that the organisation and the
   collections are present.

---

## 3. What the Bitwarden clients can and cannot do

| Capability | Web vault | Desktop | Mobile | Browser extension | CLI |
|---|---|---|---|---|---|
| Starts SSO without a click | **yes** — `/#/sso?identifier=…` is an official route | no | no | no | no |
| SSO delegation reaches the IdP with **no typing** | yes | **yes** (proxy fills the identifier) | yes (same web page) | **yes** | **yes** |
| SSO login (manual, "Log in with SSO") | yes | yes | yes | yes | `bw login --sso` |
| Passwordless vault via Key Connector | yes | yes | yes | yes (this is what masterless already provides) | yes |
| Organisations/collections provisioned server-side appear after sync | yes | yes | yes | yes | yes |
| Group→collection mapping done by the client | n/a | no | no | no | no |

Why no client can be started by the server:

* They do not load the web vault as their UI, so a redirect or an injected script
  never reaches their login screen. The desktop, the extension and the CLI do
  **delegate** the browser half of SSO to `/#/sso?…&clientId=<type>` — that is
  the page the bootstrap improves — but the decision to start it is a local
  button (`redirectToSso` in `desktop-login-component.service.ts` /
  `extension-login-component.service.ts`).
* The SSO state and PKCE verifier are generated **inside the client** before it
  opens the browser and are verified when the callback returns. A server cannot
  pre-seed them; the deep-link handler (`processDeepLink` in
  `apps/desktop/src/app/app.component.ts`) accepts only callbacks carrying a
  `code` — there is no "start SSO" deep link.
* There is no "log in" API a server could call on the user's behalf: the vault key
  must be decrypted on the device. Masterless removes the *master password*, not
  the act of logging in.
* What the proxy removes is the last piece of friction: when the delegation
  arrives without `identifier`, the bootstrap adds it, so the SSO form submits
  itself. Measured on `vaultwarden/server:1.37.5`, the sequence becomes
  `#/sso?clientId=desktop&…` → `authorize` → IdP (silent when the IdP session is
  open) → `307 bitwarden://sso-callback?code=…&state=…` — one click, no typing,
  no password.

What the clients *do* get automatically: once the reconciler has written the
membership and collection permissions, every client shows the organisation and
its collections on the next sync — no client-side group support is needed,
because Vaultwarden computes effective access server-side and ships the resulting
`collections` array.

Note that a passwordless (Key Connector) account still needs a local unlock
mechanism (biometrics or PIN) or the mobile/desktop clients log it out on restart
— that is client policy, documented in the skill/README, and cannot be set by the
server.

---

## 4. Limitations and security notes

* **Organisation RSA key pair is not generated.** The provisioner creates the
  organisation symmetric key (which is what encrypts items) but leaves
  `organizations.private_key/public_key` NULL, so sync reports
  `hasPublicAndPrivateKeys: false`. Reading/writing items and collections works;
  a human "confirm member" or key rotation performed from the web vault does not.
  The reconciler performs confirmations itself.
* **Schema coupling.** The reconciler writes Vaultwarden's own tables. The column
  set is the one that exists from the groups migration (1.29) through 1.37.5, on
  SQLite and PostgreSQL, and the integration test pins the exact DDL of 1.37.5. A
  future migration that changes these tables must be reflected here — this is the
  main maintenance cost of the feature.
* **Key custody grows.** Masterless already holds every user key; it now also
  holds the organisation key (sealed with the same wrapping secret). That is
  consistent with the project's premise but it is a real escalation: whoever can
  read masterless's SQLite and RSA key can decrypt organisation items.
* **One organisation.** Multiple organisations are not modelled; the config
  describes one. Extending it means making `organization` a map and the group
  entries carry the org.
* **Group names are the contract.** Renaming a group in the IdP or in the config
  creates a new Vaultwarden group (deterministic UUID includes the name) and
  leaves the old one behind.
* **Prune is membership-only.** Leaving a group removes the `groups_users` row;
  it does not delete groups or collections, which may be shared.

---

## 5. Verification performed

All of the following were run on this branch:

```text
cargo test                       # 55 lib + 21 integration + 3 auto-SSO + 2 provisioning
cargo test --test provisioning_live -- --ignored   # against vaultwarden/server:1.37.5
```

Live check (real Vaultwarden, real SQLite schema, real HTTP):

```text
reconcile outcome: ReconcileOutcome { organization: "ec0411c2-…", groups: ["admins"], collections: ["infra"], deferred: false }
organizations: ["Lag0 Live"]
collections: ["infra"]
```

* The wrapped `akey` was decrypted with the user's RSA private key and compared
  byte-for-byte with the sealed organisation key
  (`wrapped_key_decrypts_to_the_stored_org_key`), and an
  `AesCbc256_HmacSha256` (type 2) item sealed with that key was read back with
  it — the same two steps the client performs while loading the vault.
* Everything we seal is opened by `bitwarden-crypto` itself
  (`tests/encstring_sdk_compat.rs`) — the crate the web vault compiles to wasm —
  so the serialisation is checked against the real implementation and not only
  against ours. That test also pins the rejection of the two-field layout.
* A user without a public key is deferred (`deferred: true`) instead of receiving
  an unusable membership.
* Auto-SSO was exercised through the real binary in front of a real Vaultwarden:
  `GET /` → `302 /#/sso?identifier=lag0` + `Set-Cookie: VW_ML_SSO_ATTEMPT`;
  the same request with the marker → `200`; a successful token exchange sets
  `VW_ML_SESSION` and clears the marker.
