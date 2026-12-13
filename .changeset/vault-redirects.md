---
'@platform-sec/sensitive-string-vault': minor
---

**Breaking for a Vault behind a cross-origin redirect.** The default transport follows redirects
itself instead of leaving them to `fetch`, which followed one to any origin and sent `X-Vault-Token`
with it (the Fetch specification strips only `Authorization` at an origin boundary), so a Vault
server or anything in front of it could send the token to a host nobody named. A redirect within
the endpoint's origin is still followed, up to five hops. One to another origin is refused with the
new `VaultRedirectError`, which names the host and never the path or query, before anything is sent
there, unless the host is listed in the new `allowedRedirectHosts` option of `VaultSecretSource` and
`fetchTransport()`, and then over the endpoint's scheme only. An HA standby with request forwarding
off redirects to the active node: list the nodes. A followed hop to another host reveals the token
again under that host, through the new optional `authorizeHop` of a `VaultRequest`, so a token
bound with core's `destinations` is checked there and the audit names it. A location carrying
credentials is refused. With the default transport, an entry that is not a bare host is refused at
construction. A `fetch` of your own that does not honour `redirect: 'manual'` follows redirects
past all of this.
