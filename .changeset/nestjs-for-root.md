---
'@platform-sec/sensitive-string-nestjs': minor
---

`SensitiveModule.forRoot()` registers `SensitiveValidationPipe`, which validates and then wraps
every `@Sensitive` field in one `transform()`. It is the recommended setup, and it replaces the
application's own global `ValidationPipe`.

- `transform` is on, and `validationError` is forced to `{ target: false, value: false }`. An option
  that turns either back off is refused at construction.
- Before any exception factory sees the validation errors, `value` and `target` are removed from
  each error, and every secret is replaced in every constraint message. A custom factory that
  returns the errors verbatim, or `$value` in a message, no longer puts the secret in the response.
- `app.init()` fails with `SensitivePipeSetupError`, naming each pipe, when another
  `ValidationPipe` or a global `SensitiveTransformPipe` would run in the wrong order around it. This
  covers global, request-scoped, controller, method and parameter pipes. Before, the common shape
  (a `ValidationPipe` from `main.ts` plus the transform pipe from a module) answered 500 to every
  top-level secret, and let a secret held only in a nested DTO reach the handler unwrapped.

`SensitiveTransformPipe` keeps its behaviour for an application that keeps its own setup.
