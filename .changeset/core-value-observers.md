---
'@platform-sec/sensitive-string-lite': minor
---

Development mode, the redaction observers and memory hygiene are observers of a class rather than
checks inside the base class `Sensitive`. `SensitiveString` has all three and behaves as before. A
class from `createSensitive()` has none unless it is given them as `observers`: `devModeObserver`,
`redactionValueObserver` and `memoryHygieneObserver`.
