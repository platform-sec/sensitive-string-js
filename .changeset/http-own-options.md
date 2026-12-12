---
'@platform-sec/sensitive-string-http': patch
'@platform-sec/sensitive-string-fetch': patch
'@platform-sec/sensitive-string-undici': patch
'@platform-sec/sensitive-string-axios': patch
'@platform-sec/sensitive-string-got': patch
'@platform-sec/sensitive-string-ky': patch
'@platform-sec/sensitive-string-express': patch
'@platform-sec/sensitive-string-fastify': patch
'@platform-sec/sensitive-string-nestjs': patch
---

The HTTP clients and server integrations read their options through `ownOptions()`, so an option
the caller left out stays absent after a merge of untrusted JSON has written
`{"__proto__": {...}}` somewhere in the process. Before, the option was read from
`Object.prototype`. With `allowInsecureTransport` polluted, a credential was sent over plain
`http://`. With `allowedHosts` polluted, a redirect to the attacker's host was followed with the
credential header still attached. An inherited request field (`proxy`, `headers`, `body`, a field
spec's `klass` or `label`, the reveal context) was taken as if the caller had set it. Wrappers that
pass `{ ...init }` are covered too, because a spread copy still inherits.
