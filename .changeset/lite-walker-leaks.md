---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
---

The redaction walkers no longer let a serialized value or a reveal through four routes that property
tests found:

- `redactInStructure()` and `safeStringify()` copied a `toJSON` method into their output when the
  walk had not called it (a getter that answered differently the second time, or a Proxy that
  refused `in`), and `JSON.stringify` then called it outside the redaction scope. A function under
  `toJSON` is never copied now.
- They copied an Error's `name`, `message` and `stack` without walking them, and returned a Date
  with its own `toJSON`. The three fields are walked, and a Date comes back as a fresh one.
- `redactCopy()` returned an Error, a RegExp, a Promise or any object with a `pipe()` method by
  reference, and serializers emit their own enumerable properties. A plain object with `pipe()` is
  copied, and a pass-through object whose own properties hold a sensitive value becomes
  `[Unreadable]`.
- `containsSensitive()` and `sensitiveClassesIn()` read only plain objects, so they answered `false`
  for a value under an Error's own property or a tagged class instance. They read every object's own
  enumerable properties now, except an array's named properties and a typed array's bytes.

A payload nested deeper than the walks could recurse made `safeStringify()` throw and
`sensitiveClassesIn()` miss a class. `containsSensitive()` and `sensitiveClassesIn()` no longer
recurse, and `redactInStructure()` and `redactCopy()` put `'[Too deep]'` in place of anything below
2000 and 1000 levels.
