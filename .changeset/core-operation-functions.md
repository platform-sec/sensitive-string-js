---
'@platform-sec/sensitive-string-lite': minor
---

The operations are no longer members of the base class `Sensitive`, so a class from
`createSensitive()` carries none of them: `mask()`, `hash()`, `hmac()`, `concat()`, `map()`,
`reclassify()`, the string operations and the regex operations are functions of the value there,
with the context required. `SensitiveString` keeps each as a member, unchanged.
