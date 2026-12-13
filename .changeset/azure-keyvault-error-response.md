---
'@platform-sec/sensitive-string-azure-keyvault': patch
---

A failed read no longer hands the caller the secret or the vault access token on the error.

A 200 from Key Vault whose body is not JSON, or is cut short, raises a `RestError` with code
`PARSE_ERROR` whose message ends with the whole body, which on a read that succeeded is the secret.
Every `RestError` also keeps the response (`bodyAsText`), the parsed error document (`details`) and
the request, whose `authorization` header is the access token. `AzureSecretSource` rethrew it as it
was. Such an error is now rebuilt on its own prototype, so it is still a `RestError`, with `name`,
`code` and `statusCode` and without `request`, `response` or `details`. A refusal keeps its
message; a `PARSE_ERROR` gets one that names the code and not the body.
