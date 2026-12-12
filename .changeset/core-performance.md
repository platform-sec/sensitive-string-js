---
'@platform-sec/sensitive-string-core': patch
'@platform-sec/sensitive-string-lite': patch
---

Measured against 0.6.1, one operation per process: constructing a value with no options, `reveal()`,
`equals()`, `serialize()`, the redaction walkers and `wrapSensitiveByPath()` cost what they did,
within about 10%, or less. `checkClassifiedFieldsWrapped()` over a payload already wrapped takes
about a quarter of the time, since it no longer classifies leaves that are not strings. A value
constructed with `ttl` and `maxReveals` takes about two and a half times as long to build (some
0.5 us against 0.2 us on the machine measured) and half as long again to reveal, and `serialize()`
and `deserialize()` of a value with a deadline take two to two and a half times as long, because
each constraint is now a guard with its own state. A chain of `substring()` calls, `concat()` and
`deserialize()` take between a quarter and a half longer. `RELEASING.md` has the figures.
