<div align="center">

# Vaultwarden Masterless

</div>

**[Vaultwarden](https://github.com/dani-garcia/vaultwarden) without a master password.** Users log in through SSO; their vault
encryption keys live server-side, so there is no master password, only your SSO (and MFA, which is more important without a master password than ever).

> [!WARNING]
> **Experimental — evaluation and test instances only.** The server holds the
> keys: lose its data volume and RSA keys and the vault is unrecoverable, the opposite is true, whoever got access to the vw data and keys can decrypt any secret in the vault.
> Both sides of the patched API are owned by others (Vaultwarden releases, Bitwarden
> clients), so pin versions and check `/version`.
> Read [docs/EXPERIMENTAL.md](./docs/EXPERIMENTAL.md) before anything else.

![Passwordless login: SSO into the vault, create a credential, F5, re-authenticate through the IdP and read the credential back — no master password](./docs/assets/login.gif)

<sub>Recorded from the real stack by [`e2e-tests/record-login-gif.sh`](./e2e-tests/record-login-gif.sh)
(Keycloak + Vaultwarden + this proxy, `SSO_ONLY=true`): SSO loads the vault, a Login item is created,
F5 drops the app session and the IdP brings it back, then the item's password is revealed.</sub>

### With MFA enabled

![MFA flow: enable Authenticator-app 2FA via email code, log in with TOTP and "remember this device", create a credential, F5 skips the second factor, read the credential back](./docs/assets/mfa-login.gif)

<sub>Same flow with MFA on, recorded by [`e2e-tests/record-login-gif.sh --mfa`](./e2e-tests/record-login-gif.sh)
(Keycloak + Vaultwarden + masterless + Mailpit for the email verification code): enables the
authenticator in Settings, logs in with the TOTP code and “remember this device”, then F5 goes
straight back to the vault through the remember token.</sub>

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
 │   Clients   │──all traffic──▶│  vaultwarden-        │──proxy──────▶│  Vaultwarden │
 │ (web/apps)  │◀──patched──────│  masterless          │◀─────────────│ (unmodified) │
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
