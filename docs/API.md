# API

Everything not listed here is proxied unchanged to Vaultwarden.

## Local endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/alive` | none | Health check; returns `{"alive":true,"now":…,"build":…}` |
| GET | `/version` | none | Version + compatibility matrix (what CI tested vs what is running) |
| GET | `/user-keys` | Bearer JWT | Retrieve the caller's vault key |
| POST | `/user-keys` | Bearer JWT | Store the vault key (first-time enrolment) |
| PUT | `/user-keys` | Bearer JWT | Update the vault key |
| DELETE | `/user-keys` | Bearer JWT | Remove the vault key |
| `*` | `/**` | passthrough | Proxied to Vaultwarden when `PROXY_ENABLED=true` |

The Bearer token is the JWT Vaultwarden issued for the SSO session; it is
verified against Vaultwarden's RSA public key (`VAULTWARDEN_RSA_PUBLIC_KEY_FILE`).
An unknown key, an expired token and a token for another instance all answer
`401`.

## Synthesized endpoints

Two routes do not exist in stock Vaultwarden and are answered by the proxy so the
clients' Key-Connector flow can complete:

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/accounts/key-connector/confirmation-details/{id}` | Stub the enrolment screen asks for |
| POST | `/api/accounts/set-key-connector-key` | Translated into Vaultwarden's `POST /api/accounts/keys` |

## Patched responses

These are Vaultwarden responses with fields injected (details and rationale in
[VAULTWARDEN_PATCHES.md](../VAULTWARDEN_PATCHES.md)):

| Endpoint | Injected |
|---|---|
| `/identity/connect/token` | `KeyConnectorOption` with the base URL, `HasMasterPassword: false` |
| `/api/accounts/profile` | `usesKeyConnector: true`, organisation flags |
| `/api/sync` | profile flags + `userDecryption.keyConnectorUnlock` |
| `/api/organizations/*` | `useKeyConnector`, `keyConnectorEnabled`, `keyConnectorUrl` |

This is the fragile part of the project by construction: it depends on response
shapes that Vaultwarden and the Bitwarden clients own. See
[COMPATIBILITY.md](../COMPATIBILITY.md).