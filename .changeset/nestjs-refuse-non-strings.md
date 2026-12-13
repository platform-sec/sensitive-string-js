---
'@platform-sec/sensitive-string-nestjs': patch
---

`SensitiveTransformPipe` refuses a `@Sensitive` field that holds anything but a string, an array of
strings, `null`, `undefined` or a `SensitiveString`. It responds with a 400 that names the field and
never the value. Before, such a value was left in place for validation to reject. Under
`@Allow()`, which the README recommended, under `whitelist: false`, or with no `ValidationPipe`, a
body like `{"refreshToken": {"x": "<secret>"}}` reached the handler as a plain object, and a handler
that logged its DTO logged the secret. A `@Sensitive` field validated as a number now gets a 400 on
every request. That field was never protected.

The README's setup rules now cover what the tests measured:

- the pipe order Nest 12 actually runs;
- `$value` in a constraint message;
- `@IsString()` in place of `@Allow()`.
