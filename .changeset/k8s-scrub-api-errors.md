---
'@platform-sec/sensitive-string-k8s': patch
---

A failed read through the API server no longer passes on the client's error, which can carry the
Secret.

`@kubernetes/client-node` answers every status but 200 and 401 with an `ApiException` that quotes
the response body in its message and keeps it on `body`. A 500 or a proxy reply carrying the Secret
put its base64 data and the plaintext of its `last-applied-configuration` annotation into the error
`K8sSecretSource` threw, and a malformed 200 threw a `SyntaxError` quoting part of the value. The
source now throws `K8sApiError` (exported), which keeps the HTTP status on `code` and `statusCode`
and a `Status` reason such as `Forbidden`, and drops the body, the message and the cause. A 404 is
still an absence.
