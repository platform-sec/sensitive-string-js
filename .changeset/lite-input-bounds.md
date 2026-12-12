---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

Bounds on input whose cost grew faster than its size, found by property tests. Each refuses input
that was accepted before:

- A label is at most 256 characters. The constructor throws a `RangeError` for a longer one, and
  `deserialize()` refuses a payload carrying one.
- `revokeByPattern()` refuses a pattern that applies more than two quantifiers that repeat (`*`,
  `+`, `{2,}`, `{1,5}`; not `?`), nested or not. Three in sequence over overlapping atoms, as in `/^a.*-b.*-c.*$/`, took
  1.1 to 2.0 s against one 256-character label.
- `wrapSensitiveByClassification()` and `checkClassifiedFieldsWrapped()` throw a `TypeError` for a
  payload nested more than 64 levels deep, or for a string leaf whose dot path, indices included,
  is longer than 1024 characters. A 478 KB body 60 levels deep under 4000-character keys took 6.1 s.
