---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
---

`registerPolicy()` reads `overwrite` and `skipRedactValidation` as the caller's own fields, and
`setDevMode()` reads `logReveals` and `showPartialValue` the same way. Each is a permission, and a
polluted `Object.prototype` (a JSON merge that writes `{"__proto__": {...}}`) used to grant it for
every call that left it out: a policy whose `redact` echoes the value was accepted, an existing
policy was replaced without `overwrite`, and development mode logged a prefix of every revealed
value. A field set on a class prototype below `Object.prototype` still counts.
