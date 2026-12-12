# Browser integration threat model (future work)

This document must be approved before any browser integration code is started.
The design must use a native-messaging host registered per browser, an explicit
`allowed_origins`/`allowed_extensions` list, and no network listener.

Every message requires strict schema validation, a maximum size, an
allow-listed command, a user gesture in the extension, and an approval in
VaultX. Autofill must exact-match scheme, host, and port; it must never run in
cross-origin iframes or on `http://` origins. Homograph and punycode warnings
are required.

The extension may receive only the one requested credential and never the
master key or DEK. Clipboard fallback must use VaultX's secure clipboard path.
Requests must be rate-limited and integrated with authentication throttle
behavior. Every disclosure must create an audit event.

The new trust boundary is:

```mermaid
flowchart LR
    Browser[Web page / extension] -->|validated native message| Host[Native host]
    Host -->|approval + exact origin| Vault[VaultX UI/core]
    Vault --> Crypto[Vault crypto/storage]
```

The extension, browser, native host, page content, and network are untrusted.
The browser design must extend the main STRIDE table before implementation.
