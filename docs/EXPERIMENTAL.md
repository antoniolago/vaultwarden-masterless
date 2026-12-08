# Experimental — the long version

The README says it in three lines. This is the detail behind them.

## What "experimental" means here

The project is published for **test instances, evaluation and feedback**. It is a
reverse proxy that rewrites Vaultwarden API responses on the SSO / Key Connector
path, and both sides of that sentence are owned by someone else:

- **Vaultwarden** changes those response shapes between releases.
- **Bitwarden** owns the clients: an update can break passwordless login while
  nothing in this repository changes.

`/version` and [COMPATIBILITY.md](../COMPATIBILITY.md) exist for exactly this:
pin versions, and check what the proxy can see running before trusting it.

## The part you cannot undo

Passwordless means the **server holds the keys**. The vault key of every user is
stored server-side, encrypted at rest under this proxy's own RSA key.

- Lose the proxy's data volume **and** its RSA keys and the vault is **not
  recoverable**. There is no master password to fall back on.
- The operator of the proxy can, in principle, decrypt every vault. That is the
  deliberate trade-off of SSO-only authentication, not an oversight.

Back up the database and the RSA private key together — [OPERATIONS.md](./OPERATIONS.md).

## Start fresh, do not convert

Use a **new, throwaway Vaultwarden instance**. Items created before the switch are
encrypted under the old key hierarchy and stay undecryptable; there is no in-place
migration. Importing into a fresh instance is the intended path.

## Known rough edges

- **Mobile apps** need one device-local setting (PIN or biometrics) after the
  first login or they log themselves out: [MOBILE_CLIENTS.md](./MOBILE_CLIENTS.md).
- **No client can be started by the server.** `state` and PKCE are generated
  inside the app, so the realistic end state is *web: 0 interaction, native
  clients: 1 click*.
- **One replica.** SQLite, no concurrent writers.
- **Key rotation** is implemented for the wrapping secret; rotating the RSA key
  pair is done through it, not as a separate operation.

## If you deploy it anyway

Pin `image.tag` to a SHA, pin the Vaultwarden version, run `/version` in your
monitoring, and keep the RSA key backed up off-box. Read
[SECURITY.md](../SECURITY.md) first — reporting a vulnerability has its own
channel.