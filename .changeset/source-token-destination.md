---
'@platform-sec/sensitive-string-vault': minor
'@platform-sec/sensitive-string-doppler': minor
'@platform-sec/sensitive-string-infisical': minor
---

The token reveal states its destination when the package's own transport sends it: `tags.sink:
'http'` and the endpoint's host, as the HTTP integrations write them. A token built with core's
`destinations` was refused on every request, because the reveal stated nowhere; it is now checked
against the host of the URL the transport sends to, and refused toward any other before a request is
built. An endpoint whose own host is not that URL's host (`https://` alone, a host with no scheme)
is refused with a `TypeError` at construction. A `transport` of your own states no destination, as
before, so a host-bound token still refuses it. The check is made once: a `fetch` of your own, a
proxy installed through Node's global dispatcher, and for Vault a cross-origin redirect, which
Node's `fetch` follows with `X-Vault-Token`, carry the request past it, as each README says.
