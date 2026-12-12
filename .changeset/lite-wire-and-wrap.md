---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
---

Stricter wire and bulk-wrapping checks, from property tests:

- `deserialize()` refuses an unknown field that is non-enumerable or inherited from a class, as it
  refuses an enumerable one. It already honoured a known field found that way.
- `fromWorkerPayload()` refuses an `audited` flag that is not `true` or `false`, which it used to
  read as "not audited", accepting the payload with no hook.
- `wrapSensitiveByPath()` follows a key named `constructor`, `prototype` or `__proto__` when it is an
  own data property, as a parsed body's is, instead of leaving the string there unwrapped.
- `checkSensitiveFieldsWrapped()` reports a path through an array of objects (`cards.pan`), which
  the wrap does not follow, and `validateSensitiveFieldConfig()` reports it as unwrappable rather
  than missing. Both used to pass a payload holding those strings in the clear.
- Of two declarations that overlap through an array (`keys` and `keys.1`), the deeper wins,
  whatever order the config lists them in. A field declared credential under an array declared
  sensitive used to arrive as sensitive.
- A classification spec keeps the `fallback` it was compiled with, as it keeps its fields and rules.
