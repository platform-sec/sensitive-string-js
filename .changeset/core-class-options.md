---
'@platform-sec/sensitive-string-lite': minor
---

A class from `createSensitive()` takes its constraints as guards alone, and refuses
`SensitiveString`'s options for them (`ttl`, `maxReveals`, `revocationRegistry`, `restrictions`,
`destinations`, `releasedBy` and the rest) with a `TypeError` naming the guard to use instead. Add
`revocationGuard(registry)`, the spec of a revocation guard that checks a registry. `SensitiveString`
is unchanged.
