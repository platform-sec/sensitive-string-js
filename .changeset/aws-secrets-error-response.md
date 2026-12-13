---
'@platform-sec/sensitive-string-aws-secrets': patch
---

A failed read no longer hands the caller the response it failed on.

The SDK hangs the HTTP response on every error raised after one arrived, as the hidden `$response`,
and when a 200 fails to deserialize (a truncated body, a proxy's page, a `SecretBinary` that is not
base64) that response holds the secret. `AwsSecretSource` rethrew the SDK's error as it was. Such an
error is now rebuilt on its own class with `name`, `$fault`, `$retryable`, `$metadata` and any
socket `code`, and nothing else: no `$response`, no fields copied from the error document, and, when
the body raised it, no message, since `JSON.parse` puts the first ten characters of a body that is
not JSON into it. A service exception keeps its message. An error raised before any response is
rethrown unchanged.
