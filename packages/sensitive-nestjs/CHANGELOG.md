# @platform-sec/sensitive-string-nestjs

## 0.3.0

### Minor Changes

- 2483778: Imports the names core's root no longer exports from the core subpaths that hold them, each package
  from the ones it uses (`/redact`, `/wrap`, `/classification`, `/template`, `/redaction-marker` or
  `/reference`). Needs core 0.8.0.

### Patch Changes

- Updated dependencies [5008279]
  - @platform-sec/sensitive-string-core@0.8.0

## 0.2.0

### Minor Changes

- 2118b51: `SensitiveModule.forRoot()` registers `SensitiveValidationPipe`, which validates and then wraps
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

### Patch Changes

- da2569c: The HTTP clients and server integrations read their options through `ownOptions()`, so an option
  the caller left out stays absent after a merge of untrusted JSON has written
  `{"__proto__": {...}}` somewhere in the process. Before, the option was read from
  `Object.prototype`. With `allowInsecureTransport` polluted, a credential was sent over plain
  `http://`. With `allowedHosts` polluted, a redirect to the attacker's host was followed with the
  credential header still attached. An inherited request field (`proxy`, `headers`, `body`, a field
  spec's `klass` or `label`, the reveal context) was taken as if the caller had set it. Wrappers that
  pass `{ ...init }` are covered too, because a spread copy still inherits.
- 78d12cb: The integrations refuse a sensitive value that is not a `SensitiveString`, such as a value of a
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

- 6c7b52c: Each package's range on another package of this repository starts at that package's current
  version. A package released after a core patch that added a name it imports therefore requires
  that patch. Before, the range kept its old floor until a release fell outside it, so the package
  could be installed beside a core that lacked the name.
- ab999cd: `SensitiveTransformPipe` refuses a `@Sensitive` field that holds anything but a string, an array of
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

- ad4d8ce: The tarballs no longer carry declaration maps (`*.d.ts.map`). They pointed at `src/*.ts` files that
  no tarball ships, so an editor following one found nothing.

  Packages that still set `"module": "./dist/index.js"` no longer do. The build is CommonJS, and a
  bundler that read the field as ESM got CommonJS. Core and zod dropped it earlier.

  Each build now empties `dist` first, so a file from an older build (for example a test fixture
  from before a tsconfig excluded `src/__tests__`) cannot be packed.

- Updated dependencies [2e35f0f]
- Updated dependencies [34b0231]
- Updated dependencies [aa3af6d]
- Updated dependencies [22de47f]
- Updated dependencies [7772944]
- Updated dependencies [0a9f2ae]
- Updated dependencies [30a1109]
- Updated dependencies [3220840]
- Updated dependencies [9381298]
- Updated dependencies [0e5ec4c]
- Updated dependencies [0e5ec4c]
- Updated dependencies [78d12cb]
- Updated dependencies [b95727c]
- Updated dependencies [134574e]
- Updated dependencies [4413e53]
- Updated dependencies [539f191]
- Updated dependencies [1b38b64]
- Updated dependencies [e63ff6e]
- Updated dependencies [a491b5c]
- Updated dependencies [5fb98f7]
- Updated dependencies [5fb98f7]
- Updated dependencies [5868297]
- Updated dependencies [9377560]
- Updated dependencies [ad4d8ce]
- Updated dependencies [806b848]
- Updated dependencies [431f3d6]
- Updated dependencies [dd59297]
- Updated dependencies [6be32d4]
- Updated dependencies [d256bc6]
- Updated dependencies [2ef7e92]
- Updated dependencies [8082cf7]
- Updated dependencies [c1cd07e]
- Updated dependencies [4327c52]
  - @platform-sec/sensitive-string-core@0.7.0

## 0.1.1

### Patch Changes

- Updated dependencies [3e054e2]
- Updated dependencies [49ad21c]
- Updated dependencies [200a5c9]
- Updated dependencies [b362710]
- Updated dependencies [aa609af]
- Updated dependencies [14ed60e]
- Updated dependencies [7de6338]
- Updated dependencies [e721fbd]
- Updated dependencies [a90709f]
- Updated dependencies [785c101]
- Updated dependencies [f8377ff]
- Updated dependencies [1eb5030]
- Updated dependencies [dfe8ae4]
- Updated dependencies [342f7e4]
- Updated dependencies [1c87ee4]
- Updated dependencies [7de3033]
- Updated dependencies [98fd326]
- Updated dependencies [f1d6d96]
- Updated dependencies [5950b87]
- Updated dependencies [b92ff33]
- Updated dependencies [dbb643a]
- Updated dependencies [59ace7a]
- Updated dependencies [29c6f87]
  - @platform-sec/sensitive-string-core@0.6.0

## 0.1.0

### Minor Changes

- Establish the initial public package baseline. The root changelog records the development
  history leading to this version.
