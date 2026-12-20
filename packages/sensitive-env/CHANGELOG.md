# @platform-sec/sensitive-string-env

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

- b8af583: **Breaking for code that passed a key nobody reads.** The packages that compile a classification
  spec of their own now refuse a key they do not read, with a `TypeError` naming it, as core's wrap
  does: an `EnvSpec` reads `fields`, `rules`, `fallback` and `label`; `defineSchema()`'s specification
  reads `fields`, `rules` and `fallback` (`{ ..., strictWrites: true }` there was dropped, since the
  option belongs to the second argument); a secret source's `get()` reads `klass`, `label` and `ttl`,
  and `getJson()` and `getAll()` read `fields`, `rules`, `fallback`, `label` and `ttl`, refused
  before the provider is asked; and SOPS `derive` reads `encryptedAs`, `rules` and `allowDemotion`,
  refused when the source is built. `{ klass, options: { ttl } }` or `{ fallback, options: { ttl } }`
  loaded or fetched with no lifetime and no error before. A rule carrying a key other than `pattern`
  and `klass` is refused through core's compiler in each of them.

### Patch Changes

- 0a2bdca: Four marker checks looked only for the default `[REDACTED:` shape. A deployment that registered a
  policy rendering its own marker, or a class bound with such a policy, could therefore stringify a
  value into a marker that passed every one of them. Each check now also uses
  `containsRedactionMarker()`, which derives the marker from every registered and bound policy:

  - `toChildEnv()` and `carriesRedactionMarker()` in sensitive-env;
  - the `sendToExternal()` refusal and `hasRedactionMarker()` in sensitive-llm;
  - the `markersSeen` count in sensitive-scrub's report, which counts a custom marker once per
    string;
  - `findMarker()` in sensitive-http's `/testing`, so a "no marker" assertion fails on one.

  A policy whose marker depends on the value is found only if it declares a `markerPattern`.

- 3769925: The data-layer, configuration, hashing, decorator, Zod and testing packages read their options
  and specs through `ownOptions()`, so an option the caller left out stays absent after a merge of
  untrusted JSON has written `{"__proto__": {...}}` somewhere in the process. Before, the option was
  read from `Object.prototype`:

  - an inherited `refuse: false`, `detectUnwrapped: false` or `allowCachedPlaintext` turned a
    parameter guard or a schema check off (Drizzle, Prisma, TypeORM);
  - an inherited `keys` or `fields` returned a classified column or variable as plaintext;
  - an inherited `tags.sink` satisfied a destination binding;
  - an inherited `source`, `files` or `sensitiveDefault` loaded or defaulted secrets nobody named;
  - an inherited bcrypt `rounds` or argon2 cost stored a weaker hash, and `needsRehash()` hid it;
  - an inherited `value` or `customPattern` made a test's leak check pass.

  Options passed as a class instance now keep their getters where these packages used to spread
  them (TypeORM's `defineSchema()` defaults and `schema.column()`, `@Sensitive`). TypeORM's
  `schema.spec` is the copy, envalid's validator specs have a null prototype, and
  `zConditionalSensitive(null)` throws the configuration error.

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
- ad4d8ce: The tarballs no longer carry declaration maps (`*.d.ts.map`). They pointed at `src/*.ts` files that
  no tarball ships, so an editor following one found nothing.

  Packages that still set `"module": "./dist/index.js"` no longer do. The build is CommonJS, and a
  bundler that read the field as ESM got CommonJS. Core and zod dropped it earlier.

  Each build now empties `dist` first, so a file from an older build (for example a test fixture
  from before a tsconfig excluded `src/__tests__`) cannot be packed.

- 0e5ec4c: Each subpath's types resolve under TypeScript's node10 resolution, the default of a project that
  sets only `"module": "commonjs"`, through a `typesVersions` map. Such a project could not import a
  subpath's types before, and a consumer of vault lost the type it imports from `secrets/write`.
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
