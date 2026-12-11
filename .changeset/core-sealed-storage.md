---
'@platform-sec/sensitive-string-core': minor
---

Sealing is a storage a class is bound with rather than a branch inside the base class `Sensitive`.
`SensitiveString` has it and behaves as before. A class from `createSensitive()` seals only when it is
given `storage: sealedStorage`, and refuses `{ sealed: true }` and `fromBuffer()` otherwise.
