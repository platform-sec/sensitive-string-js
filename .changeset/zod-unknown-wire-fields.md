---
'@platform-sec/sensitive-string-zod': minor
---

`zSensitiveDeserialize()` passes every key of a payload through to `SensitiveString.deserialize()`
instead of stripping the ones it does not list, so a field no guard kind owns is reported as an issue
rather than dropped. A payload from a sender with a constraint this side does not know, which the
schema used to accept without that constraint, now fails to parse.
