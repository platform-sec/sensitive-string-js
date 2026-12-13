---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

**Breaking for untyped code.** The constructor, `fromOptional()` and `fromBuffer()` refuse an
option no class reads with a `TypeError` naming it, for `SensitiveString` and for every class from
`createSensitive()` or `bindSensitive()`. A misspelled `ttl` (`expiresIn`), a `destination` for
`destinations`, or a field a spread carried in from elsewhere was ignored, so the value lacked a
constraint its caller believed it had. TypeScript already rejected such a key in an object literal
written in place, and not in a variable or a spread. Every string key below `Object.prototype` is
checked, inherited or own, enumerable or not, which is what the option readers see; an option set
to `undefined`, a symbol key and a name `Object.prototype` has (`constructor`, `toString`) are taken
as absent, so an options object from another realm, such as a `vm` context, is read as before. The check comes before any
option is read: `fromOptional()` makes it when the value is missing too, and `fromBuffer()` before
it reads the bytes, which a refusal leaves as given. Options that are not an object (a string, a
number) are refused with a `TypeError` as well, where they were accepted.
