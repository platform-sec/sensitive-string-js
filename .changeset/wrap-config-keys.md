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
for a class. A classification spec's own keys (`fields`, `rules`, `fallback`) are not checked.
