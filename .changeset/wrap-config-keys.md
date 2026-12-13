---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

**Breaking for untyped code.** `wrapSensitiveByPath()` refuses a key a path's entry does not read
(`klass`, `label` and `options` are read), and `wrapSensitiveByClassification()` one its options do
not read (`label` and `options`), with a `TypeError` naming the key and the path, before anything
is wrapped. `{ klass: 'credential', ttl: 60_000 }`, where `{ klass, options: { ttl } }` was meant,
or `{ ttl }` handed as the classification options, wrapped every value with no deadline. As for the
constructor's options, every string key below `Object.prototype` is checked; a key set to
`undefined` and `constructor` are taken as absent. The same holds for the pair `wrapFor()` makes
for a class. A classification spec is checked for its own keys (`fields`, `rules`, `fallback`) by
`wrapSensitiveByClassification()` and `checkClassifiedFieldsWrapped()`, so `{ fallback, options }`
passed as the spec is refused rather than wrapping with no deadline; a package that compiles a
spec of its own (secrets, env, sops, typeorm) checks that spec's keys itself, or not at all. A classification rule
is read for `pattern` and `klass`, and one carrying another key is refused, in every package that
compiles a spec, since they share the compiler. `validateSensitiveFieldConfig()` throws on the key
the wrap would refuse, naming itself, rather than reporting the config valid. A missing entry, or
one that is `null` or another non-object, is refused naming its path; each entry is read once, so
the entry checked is the entry wrapped. `refuseUnreadKeys(given, known, where)`, the check itself,
is exported from both roots for code that reads its own options or configs.
