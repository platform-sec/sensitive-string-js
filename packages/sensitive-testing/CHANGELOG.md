# @platform-sec/sensitive-string-testing

## 0.3.1

### Patch Changes

- Updated dependencies [5008279]
  - @platform-sec/sensitive-string-core@0.8.0

## 0.3.0

### Minor Changes

- d49e843: A failing leak check no longer prints the secret it found. Before, several failure messages could
  still show the value or a recognisable part of it, and CI logs keep them:

  - `.not.toRevealAs(x)` quoted `x`, which is the secret whenever that assertion fails.
  - A value used as a property key appeared in the reported path.
  - A second copy cut off by the context window, or an encoded copy (base64, base64url, hex, percent
    or JSON escaping), appeared in the context.
  - `expectRedacted()` previewed output and a policy rendering that contained the value.

  The context and path are now masked: every occurrence of the value, of each encoding of it, and of
  any run of six or more characters shared with one, is replaced with `[LEAKED VALUE]`,
  `[LEAKED VALUE as base64]` (and so on) or `[PART OF LEAKED VALUE]`. A shared run can mask an
  ordinary word too. `toRevealAs` reports the two lengths and where the strings first differ. A leak
  report gives the offset, and `LeakLocation` has a new `offset` field.

  `expect.toRevealAs(raw)` used asymmetrically inside a failing `toEqual` is still printed by the
  test runner with its argument. Use the matcher form instead.

- 0e5ec4c: Requires `@platform-sec/sensitive-string-core` 0.7. The peer range moves from `^0.6.0` to
  `^0.7.0`, which a patch release would have dropped core 0.6 support with.

### Patch Changes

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
- 20796f7: `expectNotLeaked()` and `findRawValue()` no longer report a target clean when the walk stopped
  early. The walk visits at most 200,000 values so a pathological target cannot hang a suite, and a
  leak past that point passed. It now throws `LeakScanIncompleteError`, exported from the root,
  unless the value was found before the walk stopped, which is then reported as a leak.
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

## 0.2.1

### Patch Changes

- 1052e82: Republish the first release with its code. The packages published as core 0.6.0 and zod, testing
  and the ESLint plugin 0.2.0 contain no `dist`, only their README, licence and manifest, so nothing
  in them can be imported. Those versions are deprecated. This release carries the same source, built.

  The release workflow signed the right tarballs, but its publish tool repacked each package directory
  in a job that never builds, and nothing compared what reached npm with what was signed. Publishing
  now uploads the signed tarball itself and fails unless the registry then holds those exact bytes.

## 0.2.0

### Minor Changes

- 3e054e2: Hand `auditReveal` the context the operation ran under.

  The hook was called with the value and the operation and nothing else, so a sink could not tell which
  unit of work a reveal belonged to. That is not a gap anyone works around cheaply: `sensitive-prisma`
  tags each unwrap with the model, the operation and the argument path, and `sensitive-typeorm` tags
  each column write with the table and the column, and both had to install their per-value context as
  the ambient one around every single reveal so a sink could recover the tags from
  `getCurrentRevealContext()` inside its own hook. One `AsyncLocalStorage` entry per sensitive value,
  paid to move three strings.

  `auditReveal(value, details, context)` now carries it. The context is the one passed to the call, or
  the ambient one when the call passed none, which is the same context the policy's
  `checkRevealAllowed` was asked to authorize, so an audit record and an authorization decision are
  comparable after the fact. It is not always the context the hook was installed on: a reveal under a
  `createChildContext()` is audited under the child, which is exactly what makes an integration's tags
  reachable. Both packages now reveal plainly, and the entry went with the workaround.

  The argument is typed as `AuditContext`: `name`, `reason` and `tags`, and no `auditReveal`, since the
  sink reading it is that hook. The narrowing is in the type and not in a copy, so a sink may compare
  the context by identity and an audited reveal allocates nothing; `tags` is the caller's own object,
  shared by every reveal under the context, so a sink copies out what it means to keep rather than
  writing to it.

  A hook written with two parameters is unaffected, in types and at runtime. Code that calls a
  context's `auditReveal` itself must pass the third argument; the only such caller in this repository
  was the worker handoff's hook forwarder, which now passes the receiving context through so a
  forwarded sink sees the work the sender named.

  In `sensitive-string-testing`, `AuditCall` gains `context` and `AuditEntry.contextName` is read from
  what core reports rather than from the log's own name, so an entry made under a nested child is
  recorded under the child. The recorded context is a one-level copy: a record pointing at the live
  mock context would close a cycle through `calls` that `JSON.stringify` could not walk. Both helpers
  degrade rather than throw when a caller forwards the hook with two arguments, recording the mock's
  own name; they run inside the reveal gate, where a `TypeError` would surface as a failing reveal in
  somebody's suite rather than as a missing tag.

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
