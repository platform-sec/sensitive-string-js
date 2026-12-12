---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

Add guard kinds: `createSensitive({ kinds })` shapes each new value's guards from the policy and
gives guards of a known kind a wire form for `serialize()` and the worker handoff. A class from the
factory refuses a guard of a kind it was not given, a payload field no kind owns
(`UnknownWireFieldError`), a policy field no kind reads, and kinds that collide.
`UnserializableGuardError` carries `refused` and `to`.
