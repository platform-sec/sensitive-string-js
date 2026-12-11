---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
---

A value's policy comes from its binding alone: an own `policy` property written on an instance no
longer replaces it, which could render a revoked value's plaintext. `reclassify()` refuses a class
with no registered policy before reading the value, instead of returning one that throws on every
rendering.
