---
'@platform-sec/sensitive-string-core': minor
---

Add `createSensitive()`: a class bound to a frozen copy of its policies, unreachable by
`registerPolicy()`, with `extend` for members or a constructor. Derivatives and rebuilt copies are
built under the value's bound class with the base constructor alone, and `templateFor()`, `wrapFor()`
and `workerFor()` make the builders for a class. A value derived from two bindings is refused before
either is read. `SensitiveString` is now the base class `Sensitive` bound to the registry, with its
signatures unchanged.
