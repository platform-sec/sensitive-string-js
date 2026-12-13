---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

**Breaking for untyped code.** The constructor, `fromOptional()` and `fromBuffer()` refuse an
option no class reads with a `TypeError` naming it, for `SensitiveString` and for every class from
`createSensitive()` or `bindSensitive()`. A misspelled `ttl` (`expiresIn`), a `destination` for
`destinations`, or a field a spread carried in from elsewhere was ignored, so the value lacked a
constraint its caller believed it had. TypeScript already rejected such a key in an object literal
written in place, and not in a variable or a spread. The object's own string keys are checked; an
option set to `undefined`, an inherited key and a symbol key are taken as absent, as before.
