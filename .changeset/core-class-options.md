---
'@platform-sec/sensitive-string-lite': minor
---

A class from `createSensitive()` takes its constraints as guards alone, and refuses
`SensitiveString`'s options for them (`ttl`, `maxReveals`, `revocationRegistry`, `restrictions`,
`destinations`, `releasedBy` and the rest) with a `TypeError` naming the guard to use instead. Each
is read by property, as `SensitiveString` reads it, so an option held as a getter, a non-enumerable
or inherited property, or behind a Proxy is refused rather than dropped. Add
`revocationGuard(registry)`, the spec of a revocation guard that checks a registry. `SensitiveString`
is unchanged.
