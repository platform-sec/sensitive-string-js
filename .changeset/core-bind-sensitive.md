---
'@platform-sec/sensitive-string-lite': minor
---

Add `bindSensitive(cls, options)`, which binds a class declared as `class X extends Sensitive` the
way `createSensitive()` binds the class it makes, and `registryPolicies` and `sensitiveStringOptions`,
which give such a class the live policy registry and `SensitiveString`'s options. `SensitiveString`
is bound this way and is unchanged.
