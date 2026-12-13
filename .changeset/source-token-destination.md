---
'@platform-sec/sensitive-string-vault': minor
'@platform-sec/sensitive-string-doppler': minor
'@platform-sec/sensitive-string-infisical': minor
---

The token reveal states its destination when the package's own transport sends it: `tags.sink:
'http'` and the endpoint's host, as the HTTP integrations write them. A token built with core's
`destinations` was refused on every request, because the reveal stated nowhere; it now reaches the
host it names and is refused toward any other before a request is built. A `transport` of your own
states no destination, as before, so a host-bound token still refuses it.
