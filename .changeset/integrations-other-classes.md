---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
'@platform-sec/sensitive-string-data': patch
'@platform-sec/sensitive-string-decorators': patch
'@platform-sec/sensitive-string-drizzle': patch
'@platform-sec/sensitive-string-env': patch
'@platform-sec/sensitive-string-envalid': patch
'@platform-sec/sensitive-string-http': patch
'@platform-sec/sensitive-string-kdf': patch
'@platform-sec/sensitive-string-nestjs': patch
'@platform-sec/sensitive-string-prisma': patch
'@platform-sec/sensitive-string-secrets': patch
'@platform-sec/sensitive-string-typeorm': patch
---

The integrations refuse a sensitive value that is not a `SensitiveString`, such as a value of a
class from `createSensitive()` or `bindSensitive()`, or one from another copy of the library,
instead of taking it for plain data. Before, such a value failed their `instanceof SensitiveString`
test and went on without an error: sensitive-data's parameter guard let it reach the driver,
which bound its redaction marker; a TypeORM column stored the marker; sensitive-http sent its
`klass` and `label` as a request body, or a custom marker as a header; sensitive-envalid left the
variable out of the child's environment; sensitive-prisma passed it on in the query arguments; and
the NestJS pipe walked into it as an object.
The value never left as plaintext. Drizzle, kdf, the decorators and `put()` already refused it,
under messages that named the wrong problem. Each now throws `NotSensitiveStringError`, or
`ForeignCopyError` for another copy's value. sensitive-data's `findUnsafeParameter` and
`redactParameters` and sensitive-env's `carriesRedactionMarker` treat any sensitive value as
they treat a `SensitiveString`, since they refuse or censor rather than reveal.

Core exports the check they use, `isSensitiveStringValue(value, operation)`, and
`NotSensitiveStringError`. Lite's `isSensitiveValue(value, operation)`, which answers for a value
of any class and refuses another copy's, is public and exported from both roots.
