---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

A copy of the lite package of another version throws `DuplicateCopyError` at load, naming both
copies, since every copy shares its process-global state. A second copy of the same version loads,
as a module reset, a hot reload or a bundler that emits the package into two files (Next.js does by
default) makes one. A value from another copy or evaluation is refused with `ForeignCopyError`
wherever it is handed in, instead of being taken for a plain object, and the message says how to
load one copy. The
redaction walkers render such a value as `[Unreadable]` rather than throw. Two copies of core that
share one lite keep sharing their state, and a value of one passes the other's brand checks; a
derivation that combines values of the two (`concat()`, a template tag, `hmac()` with a protected
key) is refused, as for any two bindings.
