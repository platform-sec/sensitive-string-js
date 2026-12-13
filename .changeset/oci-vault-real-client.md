---
'@platform-sec/sensitive-string-oci-vault': patch
---

Reads work against the real `oci-secrets` client, and a body that is not JSON is not quoted in the
error.

- The client returns a bundle's `timeCreated`, `timeOfExpiry` and `timeOfDeletion` as the strings
  they arrived as, although its types say `Date`, and `OciSecretSource` called `toISOString()` on
  them, so every read of a bundle carrying `timeCreated` threw a `TypeError` before anything was
  wrapped. The dates are now parsed, and a `timeOfExpiry` that does not parse fails the read with a
  `SecretPayloadError` rather than handing out the value with no deadline.
- A 200 whose body is not JSON raised a `SyntaxError` carrying the body's first ten characters, and
  it was rethrown as it was. Its message is now replaced.
- A bundle whose `contentType` is not an enum-shaped name is refused without quoting it, since in a
  malformed bundle that field may hold anything.
