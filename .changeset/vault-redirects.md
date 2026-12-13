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
`fetchTransport()`. An HA standby with request forwarding off redirects to the active node: list the
nodes. An entry that is not a bare host is refused at construction.
