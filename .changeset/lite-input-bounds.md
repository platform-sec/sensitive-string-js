---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

Bounds on input whose cost grew faster than its size, found by property tests. Each refuses input
that was accepted before:

- A label is a string of at most 256 characters. The constructor throws a `RangeError` for a
  longer one and a `TypeError` for one that is not a string, and `deserialize()` refuses a payload
  carrying either. `concat`, `hash`, `hmac`, `matchGroups` and a template with a `label` refuse a
  label they would compose past 256 characters before reading their sources, so the refusal
  audits and charges nothing.
- `revokeByPattern()` refuses a pattern whose backtracking exceeds a budget of 16 bits: an unbounded
  quantifier counts 8, `?` 1, a range or an alternation the log2 of its choices, a fixed count
  nothing. Two unbounded quantifiers fit; three over overlapping atoms, as in `/^a.*-b.*-c.*$/`,
  took 1.1 to 2.0 s against one 256-character label. A backreference is refused.
- `wrapSensitiveByClassification()` and `checkClassifiedFieldsWrapped()` throw a `TypeError` for a
  payload nested more than 64 levels deep, or for a string leaf whose dot path, indices included,
  is longer than 256 characters. A 478 KB body 60 levels deep under 4000-character keys took 6.1 s.
  A rule runs once per leaf against the path, so a rule quadratic in its input, as
  `/secret.*key/i` is against a path repeating `secret`, costs that per leaf: a 1.26 MB body of
  100 000 such leaves takes about 1 s. Anchor rules or match literals.
  A label function given to the wrap must return at most 256 characters.
