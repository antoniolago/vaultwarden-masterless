# Mobile clients

A passwordless account has no master password to unlock with, and the Bitwarden
apps **log themselves out** when an account has neither a master password nor a
PIN/biometrics. The code behind it is blunt:

```kotlin
// Android app, VaultUnlockViewModel
if (!activeAccount.hasManualUnlockMechanism) logout()
```

The symptom is "I have to log in again every time I restart the app", with the
server looking perfectly healthy and the logins succeeding.

## One device-local setting, after the first login

1. **Settings → Account security → Unlock options** → enable **Unlock with PIN
   code** (works everywhere) and/or **Unlock with biometrics**.
2. On the same screen, make sure **Vault timeout**'s action is **Lock**, not
   *Log out*.

That first step is what stops the logouts. It cannot be set from the server: the
unlock mechanism is device-local state, and no API flag changes it.

The proxy logs a warning when it sees the same device authenticating over and
over — that repeating pattern is the signature of this condition.

## What the server can and cannot do for native clients

- Delegated SSO works: the desktop/extension/CLI hand off to the web vault with
  `clientId`, `state` and PKCE, and Vaultwarden's `sso::authorize_url` picks the
  right callback (`bitwarden://sso-callback`, `localhost:8065-8070`). The
  achievable end state is **1 click, 0 typing**.
- The server cannot *start* a flow for a client: `state` and the PKCE pair are
  generated inside the app, and the desktop deep-link handler only accepts a
  callback carrying `code`.
- With `AUTO_SSO_ENABLED=true` the web vault opens straight into the SSO form, so
  the click is usually the only interaction left.

## The email field is a formality

The native clients ask for an email address before they will hand you to the
IdP — desktop, mobile and the browser extension all do. **Type anything.**
Nothing validates it and nothing uses it to authenticate: the app only needs a
string to build the SSO URL it opens, and the account that ends up signed in is
whichever one the IdP authenticates. A syntactically valid value
(`a@b.co`) is enough if the client's own input mask complains.

In the web vault with auto-SSO there is no field at all — `/` goes directly to
the IdP. The field is a property of the apps, not of the server, and there is no
server-side switch that removes it.