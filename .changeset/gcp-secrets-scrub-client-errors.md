---
'@platform-sec/sensitive-string-gcp-secrets': patch
---

A failed Secret Manager call no longer passes on the client's error, which can carry the response.

Over the REST transport (`fallback: true`) gax pastes a failure body that is not JSON into the error
message and keeps every failure body under a symbol, and a 200 with malformed JSON is reported with
V8's `SyntaxError` text, which quotes the characters around the fault. A proxy reply that quoted the
response put the secret into the error `GcpSecretSource` threw. The source now throws
`GcpSecretError` (exported), which keeps the gRPC status on `code`, the HTTP status on
`httpStatusCode` and the `ErrorInfo` `reason` and `domain`, and drops the message, the details, the
metadata and the cause. `NOT_FOUND` is still an absence.

The README now says that `GOOGLE_SDK_NODE_LOGGING=secret-manager` makes the client log every
response, payload bytes included, before this package sees it.
