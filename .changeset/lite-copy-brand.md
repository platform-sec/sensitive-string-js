---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

A second copy of the lite package at another path throws `DuplicateCopyError` at load, naming both
copies, and a value from another copy, or from before a `resetModules()` or hot reload, is refused
with `ForeignCopyError` wherever it is handed in, instead of being taken for a plain object. The
redaction walkers render such a value as `[Unreadable]` rather than throw. Two copies of core that
share one lite keep sharing their state, and a value of one passes the other's brand checks; a
derivation that combines values of the two (`concat()`, a template tag, `hmac()` with a protected
key) is refused, as for any two bindings.
