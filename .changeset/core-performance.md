---
'@platform-sec/sensitive-string-core': patch
---

Measured against 0.6.1, one operation per process: constructing a value with no options, `reveal()`,
`equals()`, `serialize()` and `wrapSensitiveByPath()` cost what they did, within about 25%. A value
constructed with `ttl` and `maxReveals` takes about five times as long to build (some 1.4 us against
0.3 us on the machine measured) and between a third and a half longer to reveal, because each
constraint is now a guard with its own state. A chain of `substring()` calls and `deserialize()`
take a little under twice as long. `RELEASING.md` has the figures.
