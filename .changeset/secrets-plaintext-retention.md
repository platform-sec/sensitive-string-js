---
'@platform-sec/sensitive-string-secrets': patch
---

Two copies of secret material that outlived a load are gone, and the sweep sees where SDKs keep a
response.

- `decodeBase64` and `decodeBase64Map` validated the encoded secret with a regular expression, and a
  successful match leaves its subject in V8's legacy statics: after a Kubernetes Secret load,
  `RegExp.input` (also `RegExp.$_` and `RegExp.leftContext`) held the base64 of the last value
  decoded, readable by any code in the process until the next successful match anywhere. The
  validation is now a loop and accepts exactly what the pattern accepted.
- The cache kept every unwrapped leaf of a bulk load for its TTL, including the ones no call can
  return. `materialize` leaves an array or a number unwrapped whatever its class, so
  `{ "backup_codes": ["..."] }` read with `getAll(ref, { fallback: 'credential' })` stayed in the
  cache as plaintext for a minute after a read that never handed it out. A cache entry now keeps an
  unwrapped leaf only if it is a string or a field `getJson` declared, which is everything either
  call returns.
- `assertNoCanaryInError`, and so `sweep`, now also walk an error's own properties, non-enumerable
  and symbol-keyed ones included, through the new `errorPropertyText` in `/testing`. AWS, Azure,
  `@kubernetes/client-node` and google-gax all keep a response body on an error where
  `JSON.stringify` and the message do not reach.
