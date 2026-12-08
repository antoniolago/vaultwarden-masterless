# Examples

Copy-paste starting points. Every one of them is fictional: the company, the
realm, the domain and the registry are placeholders, chosen so that nothing here
points at a real deployment.

| file | what it is |
|---|---|
| [`keycloak-sso.yaml`](keycloak-sso.yaml) | Flux `OCIRepository` + `HelmRelease`: proxy + bundled Vaultwarden behind a Keycloak **you already run**, with auto-SSO and group-driven provisioning |
| [`secrets.yaml`](secrets.yaml) | skeleton for the three Secrets that example references — all values are placeholders |

## Placeholders

| in the example | replace with |
|---|---|
| `registry.aurora.example.com/charts` | your OCI registry and project for the chart |
| `registry.aurora.example.com/apps` | your registry path for the **image** (public, or add `imagePullSecrets`) |
| `cofre.aurora.example.com` | the public host clients reach |
| `id.aurora.example.com`, realm `aurora` | your IdP issuer |
| `Aurora Labs`, `AURORA` | your organisation display name and its SSO identifier |
| `block-storage`, `shared-storage` | a block/`ReadWriteOnce` class for the key store, and a shared class for attachments |
| `cofre` (namespace) | anything, as long as all three files agree |

## Order

```sh
kubectl create namespace cofre
kubectl -n cofre apply -f examples/secrets.yaml     # fill the values first
# create the IdP client `provisioning` (read-only, lists groups) and the
# `cofre` client (the one users log in with) — both secrets go in the file above
kubectl -n cofre apply -f examples/keycloak-sso.yaml
```

The image has to exist before the HelmRelease is healthy: if you apply the
manifest first, the kubelet keeps retrying and the pod comes up on its own once
the tag is pushed.

## Things that bite

- **The Key Connector store must not live on a network share.** It is SQLite: a
  lock per transaction, and on NFS/SMB each one turns into a round trip to the
  lock daemon. Use a block volume. Attachments are just files and are fine on
  shared storage.
- **`syntheticOrgIdentifier` and `autoSsoIdentifier` must be the same string**,
  and it has to be one Vaultwarden's
  `/api/organizations/domain/sso/prevalidate` accepts — otherwise the SSO form
  never resolves the organisation.
- **Pin the image tag explicitly.** In many registries the `0.2.x`/`0.3.x` tags
  are chart artifacts, not images; the default lands you in `ImagePullBackOff`.
- **`orgSetup.enabled: false`** unless you have fixed the chart's setup Job: it
  calls `/api/accounts/organizations` without the admin token header. Create the
  organisation in `/admin` after the first login.
- **The apps ask for an email before they will open the IdP.** Desktop, mobile and
  the browser extension all do; type anything (`a@b.co` if the input mask is
  picky). Nothing validates it and nothing authenticates with it — the field is
  local to the app and the account is whichever one the IdP authenticates. Only
  the web vault, with `autoSsoEnabled`, skips the field entirely.
- **Two Vaultwarden instances never share a database.** Migrating later means
  exporting and importing, not pointing a second pod at the same schema.