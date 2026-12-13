---
'@platform-sec/sensitive-string-env': minor
'@platform-sec/sensitive-string-secrets': minor
'@platform-sec/sensitive-string-sops': minor
'@platform-sec/sensitive-string-typeorm': minor
---

**Breaking for code that passed a key nobody reads.** The packages that compile a classification
spec of their own now refuse a key they do not read, with a `TypeError` naming it, as core's wrap
does: an `EnvSpec` reads `fields`, `rules`, `fallback` and `label`; `defineSchema()`'s specification
reads `fields`, `rules` and `fallback` (`{ ..., strictWrites: true }` there was dropped, since the
option belongs to the second argument); a secret source's `get()` reads `klass`, `label` and `ttl`,
and `getJson()` and `getAll()` read `fields`, `rules`, `fallback`, `label` and `ttl`, refused
before the provider is asked; and SOPS `derive` reads `encryptedAs`, `rules` and `allowDemotion`,
refused when the source is built. `{ klass, options: { ttl } }` or `{ fallback, options: { ttl } }`
loaded or fetched with no lifetime and no error before. A rule carrying a key other than `pattern`
and `klass` is refused through core's compiler in each of them.
