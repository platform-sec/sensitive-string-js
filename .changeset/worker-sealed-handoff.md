---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

The worker handoff rebuilds a sealed value sealed. `toWorkerPayload()` lists the keys of the values
that were sealed, or built with `fromBuffer()`, in the payload's new `sealed` field, and
`fromWorkerPayload()` rebuilds each of them with `{ sealed: true }` under the receiving side's own
key, so once the payload is consumed the worker holds no live string for it. Before, every value
arrived unsealed, and a value whose protection was that it is held as ciphertext lost it at the
boundary. **Breaking for a receiver made by `workerFor()` for a class with no sealing storage:** it
refuses such a payload with `UnshareableConstraintError` (constraint `'sealed'`), before anything
is rebuilt, and consumes it. A `sealed` field that is not a list of the payload's keys is refused
as malformed. A receiver from an earlier version ignores the field and rebuilds the value unsealed,
as before.
