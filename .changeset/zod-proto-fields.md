---
'@platform-sec/sensitive-string-zod': patch
---

`zSensitiveDeserialize()` reports a payload with an own `__proto__` key or an inherited field as an
issue. Zod's object schema copies neither into its output, so `deserialize()` never saw them to
refuse them, and the schema accepted a payload core refuses.
