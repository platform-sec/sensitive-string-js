---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
---

`wrapSensitiveByPath()` and `unwrapSensitiveByPath()` refuse a list of paths given in place of the
config object with a `TypeError`. `['auth.token']` has the keys `'0'`, so the walk found no path
and returned every field as the plain string it was, with nothing to say a field had been left
unprotected. TypeScript rejects the list; untyped code did not.
