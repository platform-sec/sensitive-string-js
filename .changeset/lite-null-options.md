---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
---

`null` as the options argument is no options again, as in 0.6.1, for the constructor and
`fromOptional()` of every class. Before this, both handed it to the option readers, which read a
property of it and threw `TypeError: Cannot read properties of null (reading 'ttl')`, while
`fromBuffer()` took it. The type never allowed `null`, so this reached untyped callers and code that writes
`opts ?? null`.
