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
is rebuilt, and consumes it unless `keepPayload` is set. A `sealed` field that is not a list of
the payload's keys is refused as malformed. **Breaking across versions:** a payload that lists a
sealed value is marked `__sensitiveWorkerPayload: 2`, which a receiver of 0.6 refuses as malformed
rather than ignoring the field and rebuilding the value as a string, so a `fork` whose child runs
an older install fails closed; a payload with nothing sealed is still marked 1 and crosses as
before. 0.6 reports it as a payload carrying no marker, and does not consume a payload it refuses,
so the plaintext stays in `workerData` or the message while that object lives: drop it. This
version reads both, and refuses a payload marked 2 whose `sealed` list was taken out.
