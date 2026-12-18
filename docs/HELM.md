# Helm chart

One chart, three choices: the proxy alone in front of your Vaultwarden, or the
whole stack (proxy + Vaultwarden + Keycloak) in a fresh namespace.

```
charts/vaultwarden-masterless/
├── Chart.yaml
├── values.yaml
└── templates/          # proxy, bundled Vaultwarden, bundled Keycloak, PVC, secrets
```

## OCI artifacts

The chart and the image are published to GHCR by CI:

```bash
# Helm chart
helm pull oci://ghcr.io/antoniolago/charts/vaultwarden-masterless --version 0.5.1

# Container image
docker pull ghcr.io/antoniolago/vaultwarden-masterless:<tag>
```

## Bundled stack (proxy + Vaultwarden + Keycloak)

No external dependencies beyond a cluster and a domain. Keycloak is configured
by an init job (realm, OIDC client, demo user), which takes ~2 minutes.

```bash
helm install demo oci://ghcr.io/antoniolago/charts/vaultwarden-masterless \
  --version 0.5.1 \
  --namespace vaultwarden-masterless-demo --create-namespace \
  --set fullnameOverride=demo \
  --set image.repository=ghcr.io/antoniolago/vaultwarden-masterless \
  --set image.tag=main \
  --set config.userKeysUrl=https://vault.example.com/user-keys \
  --set vaultwarden.enabled=true \
  --set vaultwarden.domain=https://vault.example.com \
  --set vaultwarden.sso.authority=https://keycloak.example.com/realms/demo \
  --set vaultwarden.sso.clientSecret.value=my-vw-client-secret \
  --set keycloak.enabled=true \
  --set keycloak.hostname=https://keycloak.example.com \
  --set keycloak.adminPassword.value=admin \
  --set keycloak.setup.clientSecret.value=my-vw-client-secret \
  --set keycloak.setup.demoUser.password.value=demo
```

Then log in at `https://vault.example.com`:

| Field | Value |
|---|---|
| Email | `demo@demo.masterless.example` |
| SSO user | `demo` |
| SSO password | `demo` (change via `keycloak.setup.demoUser.password`) |

## Proxy only, in front of an existing Vaultwarden

```bash
helm install masterless oci://ghcr.io/antoniolago/charts/vaultwarden-masterless \
  --version 0.5.1 \
  --namespace vaultwarden \
  --set config.vaultwardenUrl=http://vaultwarden:80 \
  --set config.userKeysUrl=https://vault.example.com/user-keys \
  --set vaultwarden.enabled=false \
  --set vaultwardenRsaPublicKey.existingSecret=vw-rsa-pub-key \
  --set image.repository=ghcr.io/antoniolago/vaultwarden-masterless \
  --set image.tag=main
```

The secret named by `vaultwardenRsaPublicKey.existingSecret` must contain
`rsa_key.pub.pem` (Vaultwarden's public key). `rsaKeys.existingSecret` optionally
supplies the proxy's own `rsa_private.pem` / `rsa_public.pem`; leave it empty and
the chart generates them once and keeps them for the life of the release.

## RSA key separation (proxy vs bundled Vaultwarden)

With `vaultwarden.enabled=true` the chart keeps two secrets with **different
trust boundaries**:

| Secret | Keys | Mounted by |
|---|---|---|
| `<fullname>-rsa` | proxy `rsa_private.pem` / `rsa_public.pem` + Vaultwarden **public** key (`vw_rsa_key.pub.pem`) | proxy pod only (`items:` allowlist — the proxy pod never mounts a Vaultwarden private key) |
| `<fullname>-vw-keypair` | Vaultwarden signing keypair `vw_rsa_key.pem` / `vw_rsa_key.pub.pem` | Vaultwarden pod init container only (`items:` `vw_rsa_key.pem`) |

A compromise of the internet-facing proxy pod therefore does not hand over the
Vaultwarden JWT signing key; `/user-keys` still trusts Vaultwarden-signed access
tokens, so keep this split in place when reviewing the threat model.

Upgrading from a release that stored all four keys in `<fullname>-rsa`: the
`pre-upgrade` Helm hook (`<fullname>-key-split`) runs before the new pods start,
copies `vw_rsa_key.pem` + `vw_rsa_key.pub.pem` into `<fullname>-vw-keypair`
(refusing to overwrite a different existing key), and removes `vw_rsa_key.pem`
from `<fullname>-rsa`. The proxy pod mounts the allowlist above regardless, so
even a partially migrated Secret never exposes the private key in the proxy.
The hook is skipped when `rsaKeys.existingSecret` or `rsaKeys.privateKey` is
set (user-managed proxy keys). Verify after upgrading:

```bash
kubectl -n <ns> get secret <fullname>-rsa -o jsonpath='{range .data}{@}{"\n"}{end}' |   jq -r 'keys[]'   # expect rsa_private.pem, rsa_public.pem, vw_rsa_key.pub.pem
kubectl -n <ns> get secret <fullname>-vw-keypair -o jsonpath='{.data}' | jq 'keys'
```

## Examples

Ready-to-copy manifests live in [`../examples/`](../examples/): the whole stack —
proxy plus bundled Vaultwarden — behind a Keycloak you already run, with auto-SSO
and group-driven provisioning. Every identifier in them is fictional: `Aurora
Labs`, realm `aurora`, `cofre.aurora.example.com`, `registry.aurora.example.com`.

<details>
<summary><b>The complete manifest</b> — Flux <code>OCIRepository</code> + <code>HelmRelease</code>, 188 lines</summary>

```yaml
---
# A worked example: the whole stack behind a Keycloak that you already run.
#
# Everything here is fictional on purpose — the company, the realm, the domain
# and the registry are placeholders. Copy this file, replace the values marked
# `<...>` with your own, and delete what you do not use.
#
# The shape is what matters:
#
#   clients ─► proxy (this chart) ─► Vaultwarden (bundled) ─► PostgreSQL
#                    │
#                    └─ Key Connector key store (SQLite on a block volume)
#
# Why the proxy sits in front: it holds each user's wrapped encryption key, so
# after the IdP login the vault opens without a master password. The browser and
# the desktop/mobile clients only ever talk to the proxy's Service.
apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: vaultwarden-masterless
  namespace: cofre
spec:
  interval: 12h
  url: oci://registry.aurora.example.com/charts/vaultwarden-masterless
  ref:
    # Pin a range, not `latest`: the chart and the image are versioned together
    # and a silent minor bump can change the Key Connector payload shape.
    semver: "0.6.x"
---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: cofre
  namespace: cofre
spec:
  releaseName: cofre
  targetNamespace: cofre
  interval: 30m
  chartRef:
    kind: OCIRepository
    name: vaultwarden-masterless
    namespace: cofre
  install:
    remediation:
      retries: 3
  upgrade:
    remediation:
      retries: 3
      remediateLastFailure: true
  values:
    # Pins the object names the rest of your infra refers to: Service
    # `masterless` (the port the Ingress/VirtualService must point at), PVCs
    # `masterless-data` and `masterless-vaultwarden-data`, and
    # app.kubernetes.io/name=vaultwarden-masterless on the pods.
    fullnameOverride: masterless

    # Secrets the proxy reads through `env:<NAME>` inside provisioningConfig
    # below. Keeping them here (instead of in the ConfigMap) means the group
    # source credentials and the database URL never sit in a rendered config.
    # `optional: true` lets the pod start before the Secrets exist.
    extraEnvFrom:
      # DATABASE_URL — the Vaultwarden database. Provisioning writes straight
      # into the organisation/collection tables, so it needs the same connection
      # Vaultwarden uses.
      - secretRef:
          name: cofre-db
          optional: true
      # Client secret of the IdP client used to read groups.
      - secretRef:
          name: cofre-provisioning
          optional: true

    image:
      repository: registry.aurora.example.com/apps/vaultwarden-masterless
      # Never rely on the chart default here: in most registries the 0.2.x/0.3.x
      # tags are chart artifacts, not images, and the pod ends in
      # ImagePullBackOff. Pin the image build that matches your chart.
      tag: "0.6.0"
      pullPolicy: IfNotPresent

    config:
      # Must match the public host: it is the URL clients call to hand over and
      # fetch user keys.
      userKeysUrl: "https://cofre.aurora.example.com/user-keys"
      logLevel: "info"
      # The Vaultwarden release the proxy was tested against — see
      # COMPATIBILITY.md in this repo. Bump both ends together.
      compatVwVersion: "1.37.5"
      # Synthetic organisation the proxy reports during the Key Connector flow.
      syntheticOrgName: "Aurora Labs"
      syntheticOrgIdentifier: "AURORA"

      # Auto-SSO: the proxy injects a bootstrap into the web vault document so
      # the SPA lands on `/#/sso?identifier=AURORA` and submits the SSO form
      # itself. Deliberately not a 302 on `/`: the desktop client and the
      # browser extension delegate SSO to that same page with clientId/state/
      # codeChallenge, and a server redirect would drop them.
      #
      # The identifier has to be accepted by Vaultwarden's
      # /api/organizations/domain/sso/prevalidate — that is why it matches the
      # synthetic organisation above.
      autoSsoEnabled: "true"
      autoSsoIdentifier: "AURORA"

      # --- Group-driven provisioning (optional but this is the useful part) ---
      #
      # Creates the organisation, one collection per group, and puts each person
      # in the collection their IdP group grants. Nothing secret is written here:
      # `env:` is resolved in the process from extraEnvFrom above, and a missing
      # variable logs a failure instead of taking the pod down.
      provisioningConfig: |
        {"enabled":true,
         "databaseUrl":"env:DATABASE_URL",
         "organization":{"name":"Aurora Labs","billingEmail":"it@aurora.example.com","ownerEmail":"owner@aurora.example.com"},
         "groups":{
           "Platform":{"collections":{"Platform":"manage"}},
           "Finance":{"collections":{"Finance":"write"}},
           "Marketing":{"collections":{"Marketing":"write"}},
           "Support":{"collections":{"Support":"write"}}},
         "groupSource":{"kind":"keycloak","url":"https://id.aurora.example.com","realm":"aurora",
                        "clientId":"provisioning","clientSecret":"env:PROVISIONING_IDP_CLIENT_SECRET"},
         "prune":true}

    # Key Connector key store: one SQLite file. Give it a block volume, not a
    # network share — SQLite takes a lock per transaction and on NFS/SMB every
    # one of them turns into a round trip to the lock daemon.
    persistence:
      enabled: true
      storageClass: "block-storage"
      size: 1Gi

    # --- Bundled Vaultwarden ---
    vaultwarden:
      enabled: true
      image:
        repository: vaultwarden/server
        # Same version the proxy declares compatibility with.
        tag: "1.37.5"
        pullPolicy: IfNotPresent

      domain: "https://cofre.aurora.example.com"
      # Password signup off: SSO is the only door.
      signupsAllowed: "false"
      ssoOnly: "true"

      # Without an admin token /admin answers 404 — and /admin is the only way
      # to create the organisation, invite people and disable a user.
      adminToken:
        existingSecret: "cofre-secrets"
        key: "ADMIN_TOKEN"

      sso:
        clientId: "cofre"
        clientSecret:
          existingSecret: "cofre-secrets"
          key: "SSO_CLIENT_SECRET"
        authority: "https://id.aurora.example.com/realms/aurora"
        pkce: "true"

      # Dedicated database. Never point two Vaultwarden instances at one schema.
      databaseUrl:
        existingSecret: "cofre-db"
        key: "DATABASE_URL"

      # Attachments and icon cache. ReadWriteMany because the backup CronJob
      # mounts this volume while the pod runs.
      persistence:
        enabled: true
        storageClass: "shared-storage"
        accessMode: ReadWriteMany
        size: 2Gi

      extraEnv:
        TZ: "America/Sao_Paulo"
        # People authenticate at the IdP, so the first SSO login creates the
        # account. Without this they would have to be invited from /admin first.
        # Password signup stays off — this flag only applies to the SSO path.
        SSO_SIGNUPS_ALLOWED: "true"

      # The chart's setup Job calls /api/accounts/organizations without the
      # admin token header and fails; create the organisation in /admin after
      # the first login instead.
      orgSetup:
        enabled: false

    # You already run the IdP.
    keycloak:
      enabled: false
```

</details>

<details>
<summary><b>The Secrets it expects</b> — three of them, every value a placeholder</summary>

```yaml
---
# The three Secrets the example references. Create them with your own values —
# this file is a skeleton, every value is a placeholder.
#
#   kubectl -n cofre apply -f examples/secrets.yaml
#
# Rotating any of them means a rollout of the workload that reads it:
#   kubectl -n cofre rollout restart deploy/masterless     # proxy
#   kubectl -n cofre rollout restart deploy/masterless-vaultwarden
apiVersion: v1
kind: Secret
metadata:
  name: cofre-db
  namespace: cofre
type: Opaque
stringData:
  # Used by both Vaultwarden and the proxy's provisioning step.
  # Keep sslmode=require (or verify-full) outside a lab.
  DATABASE_URL: "postgresql://vaultwarden:<db-password>@cofre-postgres:5432/vaultwarden?sslmode=require"
---
apiVersion: v1
kind: Secret
metadata:
  name: cofre-provisioning
  namespace: cofre
type: Opaque
stringData:
  # Client secret of the IdP client that reads groups. Read-only service
  # account on the IdP side: it needs to list groups, nothing else.
  PROVISIONING_IDP_CLIENT_SECRET: "<idp-client-secret>"
---
apiVersion: v1
kind: Secret
metadata:
  name: cofre-secrets
  namespace: cofre
type: Opaque
stringData:
  # /admin token. Generate one, do not invent it:
  #   openssl rand -base64 48
  ADMIN_TOKEN: "<admin-token>"
  # Client secret of the Vaultwarden SSO client (the one users log in with).
  SSO_CLIENT_SECRET: "<sso-client-secret>"
```

</details>

What to replace, and the order to apply it in, is in
[`../examples/README.md`](../examples/README.md) — along with the traps (key store
on a block volume, identifier that has to match `prevalidate`, the email field the
native apps ask for).

## Values reference

| Value | Description | Default |
|---|---|---|
| `image.repository` | Proxy image | `ghcr.io/antoniolago/vaultwarden-masterless` |
| `image.tag` | Image tag (pin a SHA) | `""` (Chart.AppVersion) |
| `config.vaultwardenUrl` | Internal Vaultwarden URL | `""` |
| `config.userKeysUrl` | Public URL of `/user-keys` | `""` |
| `config.logLevel` | Log level | `"info"` |
| `config.syntheticOrgName` | Org name injected for Key Connector | `""` |
| `config.syntheticOrgIdentifier` | Org identifier | `""` |
| `config.autoSsoEnabled` | Redirect the web vault into SSO on open | `"false"` |
| `config.autoSsoIdentifier` | SSO identifier for that redirect | `"vaultwarden"` |
| `config.provisioningConfig` | JSON for org/group/collection provisioning (`""` = off) | `""` |
| `config.compatVwVersion` | Vaultwarden version covered by CI (`/version`) | `"1.37.5"` |
| `config.compatKcVersion` | Tested Keycloak version | `"26.3.4"` |
| `config.compatClients` | JSON of tested client versions | see `values.yaml` |
| `config.compatLastTested` | ISO date of the last compatibility run | `"2026-09-18"` |
| `config.compatStatusUrl` | URL of the compatibility matrix | Forgejo `COMPATIBILITY.md` |
| `persistence.enabled` | PVC for the SQLite database | `true` |
| `persistence.storageClass` | Storage class | `""` |
| `persistence.size` | PVC size | `1Gi` |
| `rsaKeys.existingSecret` | Secret with `rsa_private.pem` + `rsa_public.pem` | `""` (generated) |
| `vaultwarden.enabled` | Deploy bundled Vaultwarden | `false` |
| `vaultwarden.image.tag` | Vaultwarden image tag | `"1.37.5"` |
| `vaultwarden.domain` | Public Vaultwarden URL | required if enabled |
| `vaultwarden.signupsAllowed` | Allow new signups | `"true"` |
| `vaultwarden.ssoOnly` | SSO-only mode (no master password) | `"false"` |
| `vaultwarden.sso.clientId` | OIDC client ID | `"vaultwarden"` |
| `vaultwarden.sso.clientSecret.value` | OIDC client secret (plain) | `""` |
| `vaultwarden.sso.clientSecret.existingSecret` | Secret ref instead of plain | `""` |
| `vaultwarden.sso.authority` | OIDC issuer URL | required |
| `keycloak.enabled` | Deploy bundled Keycloak | `false` |
| `keycloak.hostname` | Public Keycloak URL | required if enabled |
| `keycloak.hostnameBackchannelDynamic` | Derive backchannel URLs from the request | `"true"` |
| `keycloak.adminPassword.value` | Keycloak admin password | `"admin"` |
| `keycloak.adminPassword.existingSecret` | Secret ref | `""` |
| `keycloak.setup.realm` | OIDC realm created by the setup job | `"demo"` |
| `keycloak.setup.clientId` | OIDC client created by the setup job | `"vaultwarden"` |
| `keycloak.setup.clientSecret.value` | Client secret (plain) | `""` |
| `keycloak.setup.demoUser.username` | Demo user | `"demo"` |
| `keycloak.setup.demoUser.password.value` | Demo user password | `""` |

## Notes

- **One replica only.** SQLite does not support concurrent writers; the templates
  use `strategy: Recreate`.
- The proxy must be the only entry point clients reach — point the Ingress at the
  service selected by `fullnameOverride`, not at the bundled Vaultwarden.
- `COMPATIBILITY.md` exists to be read next to a pinned `image.tag`: a client
  update can break passwordless login without anything changing in this repo.