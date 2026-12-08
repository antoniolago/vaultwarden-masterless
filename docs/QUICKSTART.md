# Quick start

Ten minutes, one host, no master password.

vaultwarden-masterless sits in front of a **stock, unmodified** Vaultwarden and
patches the API responses that decide how a client unlocks the vault. Nothing is
patched inside Vaultwarden itself.

## 1. What you need

| Piece | Notes |
|---|---|
| Vaultwarden | With SSO enabled (`SSO_ENABLED=true`). A fresh instance is safer than an existing vault — see [EXPERIMENTAL.md](./EXPERIMENTAL.md). |
| OIDC provider | Pocket-ID, Authentik, Keycloak, Zitadel… anything Vaultwarden's SSO can talk to. Your provider must emit a verified email (see [TROUBLESHOOTING.md](./TROUBLESHOOTING.md#email-verification)). |
| Vaultwarden's RSA public key | `data/rsa_key.pub.pem` from the Vaultwarden data volume. It is used to verify the JWTs Vaultwarden issues. |
| A TLS-terminating entry point | The proxy must be the only thing clients reach. |

## 2. Keys and configuration

```bash
git clone <this repo> && cd vaultwarden-masterless

# Keys that protect the stored vault keys at rest (separate from Vaultwarden's)
./scripts/generate-keys.sh ./data

# Vaultwarden's public key, for JWT verification
cp /path/to/vaultwarden/data/rsa_key.pub.pem ./data/vw_rsa_key.pub.pem

cp .env.template .env
```

Two settings actually matter in `.env`:

```bash
# Where the proxy finds Vaultwarden (internal address)
VAULTWARDEN_URL=https://vaultwarden.internal:8080

# Public URL of /user-keys. The proxy strips the /user-keys suffix before
# injecting it into responses — the client appends it itself.
USER_KEYS_URL=https://vault.example.com/user-keys
```

| Setup | `USER_KEYS_URL` |
|---|---|
| The proxy is the public entry point | `https://vault.example.com/user-keys` |
| Behind a reverse proxy on a subpath | `https://example.com/vault/user-keys` |
| Local development | `http://localhost:8484/user-keys` |

An empty `USER_KEYS_URL` does not break the proxy, but **no passwordless flags
are injected** and clients behave as if key storage were unavailable. Every other
setting is in [CONFIGURATION.md](./CONFIGURATION.md).

## 3. Run

```bash
cargo build --release
./target/release/vaultwarden-masterless
```

Containers, Kubernetes, a reverse proxy in front, and backups:
[DEPLOYMENT.md](../DEPLOYMENT.md). Helm with the bundled Vaultwarden + Keycloak
stack: [HELM.md](./HELM.md).

## 4. Point the clients at the proxy

Change DNS / your reverse proxy so that clients reach **vaultwarden-masterless**
instead of Vaultwarden. Everything else is transparent: the proxy forwards all
traffic and patches the responses that matter.

## 5. First login

With `SSO_ONLY=true` and `AUTO_SSO_ENABLED=true` there is **no Vaultwarden login
screen and no email to type**: opening the proxy sends the browser into
`/#/sso?identifier=…`, the web vault submits that form itself and the browser
lands on the identity provider. You only ever see the IdP.

1. The user completes SSO at the IdP.
2. If the account is new, the client generates a vault key and sends it to
   `POST /user-keys`; Vaultwarden shows a Key Connector domain confirmation.
3. Later logins fetch the same key with `GET /user-keys` and unlock the vault.
   No master password is ever typed.

Without auto-SSO the web vault renders its own SSO form first, where the
identifier (or email) is entered before the button opens the IdP — same flow, one
more step. Mobile apps need one device-local setting after that first login — see
[MOBILE_CLIENTS.md](./MOBILE_CLIENTS.md).

## 6. Check it

```bash
curl https://vault.example.com/alive     # {"alive":true,...}
curl https://vault.example.com/version   # version + compatibility matrix
```

`/version` also reports the Vaultwarden version the proxy can **actually see**
(`status: match | newer | older | unreachable`) next to the version the project
was tested against: [COMPATIBILITY.md](../COMPATIBILITY.md).