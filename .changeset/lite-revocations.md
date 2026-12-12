---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

A class's label and pattern revocation lists are an object it is given: `createSensitive()` and
`bindSensitive()` take `revocations`, a `Revocations` or `processRevocations`, beside
`revocationGuardKind`. `SensitiveString` is bound with `processRevocations`, the lists `revokeByLabel()`
and `revokeByPattern()` write, and behaves as before. A class given the kind and no lists is revoked by `revoke()`, a registry and
a payload marked revoked, never by a label.
