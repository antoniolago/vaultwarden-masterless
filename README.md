<div align="center">

# Vaultwarden Masterless

[![Forgejo](https://img.shields.io/badge/forgejo-%23FB923C.svg?style=for-the-badge&logo=forgejo&logoColor=white)](https://git.lag0.com.br/antoniolago/vaultwarden-masterless)

</div>

**Vaultwarden without a master password.** Users log in through SSO; their vault
encryption keys live server-side, so there is no master password to remember —
or to have at all.

> [!WARNING]
> **Experimental — evaluation and test instances only.** The server holds the
> keys: lose its data volume and RSA keys and the vault is unrecoverable. Both
> sides of the patched API are owned by others (Vaultwarden releases, Bitwarden
> clients), so pin versions and check `/version`.
> Read [docs/EXPERIMENTAL.md](./docs/EXPERIMENTAL.md) before anything else.

![Opening the vault: straight to the identity provider, then the unlocked vault — then F5 with the session dropped, which costs a redirect, not a master password](./docs/assets/login.gif)

<sub>Recorded from the real stack by [`e2e-tests/record-login-gif.sh`](./e2e-tests/record-login-gif.sh)
(Keycloak + Vaultwarden + this proxy, `SSO_ONLY=true`). The last beat drops the
app session and keeps the IdP one, then reloads: re-authentication is the redirect
you see, still with nothing typed. Re-run it any time; the GIF is regenerated.</sub>

## How it works

vaultwarden-masterless is a **reverse proxy in front of an unmodified
Vaultwarden**. It patches the responses that decide how a client unlocks a vault:

1. The user is sent **straight to the identity provider** — with `SSO_ONLY` plus
   auto-SSO there is no Vaultwarden login screen and no email to type.
2. On first login the client generates a vault key and **stores it** here.
3. Later logins **fetch that key** and decrypt the vault.
4. No master password is ever derived, typed or asked for.

```
 ┌─────────────┐                ┌──────────────────────┐               ┌──────────────┐
 │   Clients   │──all traffic──▶│  vaultwarden-        │──proxy───────▶│  Vaultwarden  │
 │ (web/apps)  │◀──patched──────│  masterless          │◀──────────────│  (unmodified) │
 └─────────────┘    JSON        │                      │               └──────┬───────┘
                                │  /user-keys ● local  │                      │
                                │  /alive     ● local  │                   SSO via
                                └────────┬─────────────┘             ┌────────┴───────┐
                                    ┌────▼─────┐                     │  OIDC / SSO    │
                                    │ SQLite   │                     │  Provider      │
                                    │ (enc DB) │                     └────────────────┘
                                    └──────────┘
```

## Quick start

```bash
./scripts/generate-keys.sh ./data
cp /path/to/vaultwarden/data/rsa_key.pub.pem ./data/vw_rsa_key.pub.pem
cp .env.template .env      # VAULTWARDEN_URL + USER_KEYS_URL, nothing else is required
cargo build --release && ./target/release/vaultwarden-masterless
```

Point clients at the proxy, log in with SSO, done — the first login enrols the
key. Step-by-step: [docs/QUICKSTART.md](./docs/QUICKSTART.md).

## Documentation

| | |
|---|---|
| [Quick start](./docs/QUICKSTART.md) | Keys, configuration, first login |
| [Configuration](./docs/CONFIGURATION.md) | Every environment variable and what it decides |
| [Helm chart](./docs/HELM.md) | One command, optionally with Vaultwarden + Keycloak bundled |
| [Deployment](./DEPLOYMENT.md) | Docker, Kubernetes, reverse proxy hardening |
| [Operations](./docs/OPERATIONS.md) | What is stored, rotation, backups, health |
| [Mobile clients](./docs/MOBILE_CLIENTS.md) | The one setting each device needs after the first login |
| [API](./docs/API.md) | Local endpoints, synthesized routes, patched responses |
| [Compatibility](./COMPATIBILITY.md) | Tested versions, and what breaks when clients update |
| [Troubleshooting](./docs/TROUBLESHOOTING.md) | Email verification, login loops, enrolment failures |
| [Security](./SECURITY.md) | Threat model and how to report a vulnerability |
| [Development](./DEV.md) | Local stack, tests, e2e suite, recording the GIF |
| [Experimental](./docs/EXPERIMENTAL.md) | The long version of the warning above |

AGPL-3.0-or-later — see [LICENSE](./LICENSE). Not affiliated with Bitwarden Inc.
or the Vaultwarden project.