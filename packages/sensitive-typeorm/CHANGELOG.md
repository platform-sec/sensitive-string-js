# @platform-sec/sensitive-string-typeorm

## 0.4.0

### Minor Changes

- 2483778: Imports the names core's root no longer exports from the core subpaths that hold them, each package
  from the ones it uses (`/redact`, `/wrap`, `/classification`, `/template`, `/redaction-marker` or
  `/reference`). Needs core 0.8.0.

### Patch Changes

- Updated dependencies [5008279]
- Updated dependencies [2483778]
- Updated dependencies [add9d92]
  - @platform-sec/sensitive-string-core@0.8.0
  - @platform-sec/sensitive-string-data@0.3.0
  - @platform-sec/sensitive-string-scrub@0.3.0

## 0.3.0

### Minor Changes

- 0f0f75f: **Breaking.** The resets of each package's process-wide state are exported from a new `/testing`
  subpath alone: drizzle's `resetClassifiedColumnNames()` and `resetPlainWriteReports()`, and
  typeorm's `resetPlainWriteReports()`. `resetClassifiedColumnNames()` forgets every column the
  package built, which turns `sensitiveLogger`'s parameter censor off for them, so a logged parameter
  of such a column prints its value; on the root, a call in application code looked like any other
  import. Change a test's import:

  ```ts
  import { resetClassifiedColumnNames } from '@platform-sec/sensitive-string-drizzle/testing';
  ```

  `classifiedColumnNames()`, still on drizzle's root, returns a copy of the names: it returned the live
  set the logger censors by, which a cast could clear to the same effect.

  Nothing gates the functions: code that imports the subpath can still call them.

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
- d256bc6: **Breaking.** The five resets of the process-wide state, `resetPolicies()`, `resetEnvironmentInfo()`,
  `resetMemoryHygiene()`, `resetSealing()` and `resetRedactionMarkerCache()`, are exported from a new
  `/testing` subpath of lite and of core alone: core's root no longer exports them, lite's
  `/registry`, `/environment`, `/hygiene`, `/sealing` and `/redaction-marker` no longer do, and
  drizzle and typeorm no longer re-export `resetRedactionMarkerCache()`. Each undoes a decision the
  application made for the whole process, `resetSealing()` making every sealed value unreadable, and
  an import of `@platform-sec/sensitive-string-core/testing` in application code is something a
  review can see. Change a test's import:

  ```ts
  import { resetPolicies } from '@platform-sec/sensitive-string-core/testing';
  ```

  Nothing gates the functions: code that imports the subpath can still call them.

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

## 0.2.0

### Minor Changes

- 1c87ee4: A shared layer under the ORM integrations, `sensitive-data`, extracted from the three that were
  already built rather than designed ahead of them. It holds the bound-parameter walk, the query-log
  redactor, the statement identifier scan, the driver error sanitizer and the write reveal context.
  Nothing installs it directly; each ORM package takes it as a peer.

  Extracting from three consumers instead of one was the point, and it is a deliberate departure from
  how `scrub` and `secrets` were built. Those shipped alongside a single first consumer and held up,
  because their consumers are homogeneous. A `customType`, a `ValueTransformer` and a client extension
  are not, and every piece of this layer differs from what any one of the three had.

  Two of those differences were gaps in shipped code, and neither was reachable by the suite of the
  package that had it, because each package's development driver could not produce the shape the other
  covered.

  **The bound-parameter walk missed a shape in each direction.** TypeORM's descended into nested
  containers and terminated on cycles, but walked only arrays and objects whose prototype is
  `Object.prototype`, so a `Map` or a bag from another realm passed the guard unchecked. Drizzle's
  walked every object shape but stopped at one level, so an instance inside a nested filter object
  passed. The shared walk does both, and both packages gain what they were missing.

  **The error sanitizer had the message and stack half in one package only.** `DrizzleQueryError`
  interpolates the parameters into its message and V8 bakes that message into the stack header at
  construction, so Drizzle's sanitizer rewrote all three copies. TypeORM's rewrote the structured
  property alone, which is correct for `QueryFailedError` and leaves nothing for the next consumer
  whose message does carry a value. The machinery now exists once and is exercised by both shapes.

  Two behaviour changes in the ORM packages follow from unifying them:

  `DrizzleParameterRefusedError.parameter` is now a `string` rather than `number | string`. A numeric
  index cannot name a position inside a container, and the walk descends into one, so the field
  carries a path such as `0.filters[1]`.

  The TypeORM write context now tags a reveal with `klass`, which the Drizzle one already did, and the
  Prisma one now tags with `sink`, which neither of the others was missing. An audit sink receiving
  records from an application using more than one of these packages can now tell them apart.

  Prisma keeps its own reveal context builder, deliberately. The shared one is per column and carries
  one of six `WriteOperation` members; Prisma's is built once per operation, its `path` is a position
  in a nested argument object rather than a column, and its `operation` is Prisma's own free-form
  name. Filling the shared shape would mean reporting `unknown` for an operation that hook actually
  knows.

  Three things were deliberately not extracted, because three consumers proved they are not shared:
  the column specification, which is a path map in one, a model-keyed object in another and a
  declaration on the column itself in the third; the drift check, which reads entity metadata, the
  runtime data model and registered column objects respectively; and the `sensitive-scrub` fragments,
  which name different properties on different errors. Each package also keeps its own error types, on
  the same reasoning that kept `SecretWriteRefusedError` where it is.

- acf3c68: Add the TypeORM integration: classified columns read back wrapped, writes unwrap through an audited
  reveal, and the query builder path where TypeORM never calls the transformer is refused rather than
  left to the driver.

  ROADMAP 3.3, which did not list TypeORM as a target. Reads and writes are one `ValueTransformer`,
  built through `defineSchema()` so the class of a column is named once next to the entity rather than
  repeated at each `@Column` and drifting from it. That hook is the right one, it is exactly what the
  ORM advertises for intercepting column values, and it is sufficient for neither of the section's two
  security constraints on its own.

  **TypeORM does not call the transformer for a query builder's named parameters.** Measured on 1.1.1:
  `qb.where('u.email = :e', { e: value })` is a SQL fragment and a name, with no `ColumnMetadata`
  connecting the two, so the parameter map is bound straight to the driver. What happens next belongs
  to the driver and the three common ones disagree. `better-sqlite3` throws. `pg` 8.23.0 binds
  `"[REDACTED:sensitive]"`, quotes included, because `prepareValue` falls through to `JSON.stringify`
  for an object with no `toPostgres` and `toJSON()` returns the marker. `mysql2` 3.24.3 stringifies it
  to the same marker, and with `SET ?` produces syntactically valid SQL assigning the instance's two
  own enumerable properties, `klass` and `label`, to columns that do not exist. Only SQLite fails
  loudly; on the two drivers TypeORM applications overwhelmingly run on, the query executes and matches
  nothing, and the same fragment in an `UPDATE ... SET` stores the marker. This is the ORM's most-used
  query API. `guardParameters()` refuses an instance or a marker at the query runner, which is the only
  seam that sees the parameter map between the query builder and the driver, and it names the
  find-options form as the fix because that one does run the transformer.

  The guard checks both parameter shapes TypeORM passes. The positional array is the usual one; the
  named map is the other, because `ds.query(sql, { e: value })` hands the runner that object unchanged
  and `better-sqlite3` answers a named-placeholder statement with `Your driver does not support named
placeholders`, so an array-only check looks correct on the driver most suites run against. The
  logger redacts both shapes for the same reason: TypeORM's own `Logger` types the argument as an
  array and a named map arrives as an object.

  The wrapper has to be idempotent per runner, and that is not tidiness. The SQLite family's driver
  caches a single query runner and returns it from every `createQueryRunner()` call, while `pg` builds
  a fresh one each time, so a wrapper without a marker would layer itself once per call and no test
  written against `pg` would ever have shown it. The uninstall flips a flag those wrappers share
  rather than restoring each runner, because a guard that remembered runners in order to restore them
  would keep every query runner the process ever made alive, which on `pg` is one per query.

  Three more surfaces carry plaintext beside the column and none is reachable from a transformer.
  `logging: ['query']`, which appears in most getting-started templates, prints every statement with
  its bound parameters, and the transformer has already run by then, so what is printed is the revealed
  value; `sensitiveLogger()` rewrites the parameters of any statement mentioning a classified column.
  `QueryFailedError` carries `parameters` as an own enumerable array on every failing statement on
  every driver, which is exactly what an error tracker serialises;
  `sanitizeQueryFailedError()` removes it through property descriptors so a throwing getter is never
  invoked, in place where the property allows it and by a prototype-preserving copy where it does not,
  and `typeormScrubFragment` is the `sensitive-scrub` seam for a payload that already reached a sink.
  And `cache: true` writes into a second table with none of the first table's grants: measured, it
  stores the driver's rows before the read transformer runs **and** the statement with its bound
  parameters as part of the cache key, so a cached lookup by a classified column leaks the predicate
  even when it selects nothing classified. `schema.check()` refuses it unless
  `allowCachedPlaintext: true` says otherwise in writing.

  Two measurements shape the README rather than the code. `save()` on an entity with N classified
  columns of which k changed costs `2N + k` reveals, because `ColumnMetadata.getEntityValue` applies
  the transformer unguarded and `SubjectChangedColumnsComputer` applies it again to answer "did this
  change" and then discards the answer; at k = 0 that is 2N reveals and no `UPDATE` statement at all.
  So `insert()` and `update()` are recommended over `save()` with a number behind it, and it is an
  audit-volume recommendation before it is a performance one. And `operation` in the audit tags is
  always `'unknown'`, permanently: a `ValueTransformer` receives one argument and is not told whether
  the value is being inserted, updated, compared for change detection or used as a predicate, and the
  only way to recover that is to read the stack, which is not something a security library does in a
  hot path.

  Both directions of the transformer guard `value == null` rather than `value === null`, which is one
  character and two ordinary paths: `IsNull()` on a nullable classified column routes through
  `transformValue` with no operand, and `upsert` passes `undefined` for a column the row object omits.
  A transformer that guards only `null` throws a `TypeError` from inside the ORM on both, and a test
  asserts that so the correction cannot silently regress.

  The package imports no `typeorm` and no driver at runtime. Every ORM type it reads is restated
  structurally, which keeps it correct in a process holding two copies of the ORM and is what lets the
  guard be right about a driver nobody has measured.

  `schema.check()` catches configuration drift in four directions, and the fourth is the one worth
  naming: an exact `fields` entry that no column on the `DataSource` matches. That is what a renamed
  table or a mistyped column name produces, and it is the failure that looks most like success,
  because the entry classifies nothing, no column is wrapped, every read returns a plain string where
  the property type promises an instance, and every other check passes. `allowUnmatchedFields` is the
  bypass for a specification deliberately shared across `DataSource`s. A `rules` entry cannot be
  checked this way, since a pattern has no list of names behind it, and the README says so. The other
  three are a classified column with no transformer, a transformer the specification no longer
  classifies, and a transformer built for a different path than the column it sits on, which works and
  audits every reveal under the wrong column.

  The DDL for a classified column is byte-identical to the DDL without it, measured, so adoption is a
  one-line diff per column with no migration.

  Named as uncovered in the README rather than implied: `ds.query()` and `getRawMany()` return
  plaintext, with `hydrateRaw()` as the audited bypass; `Raw()` builds SQL and binds nothing;
  migrations and seed scripts bypass everything here; `softDelete()` leaves the plaintext row; there is
  no read and write subpath split, because a `ValueTransformer` is one object holding both directions;
  and there is no compile-time guarantee, because a TypeORM property is typed by the author's own
  annotation and no transformer can make the compiler check it. The Mongo driver is not supported and
  not measured. See ADR-004.

### Patch Changes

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

- 1c87ee4: `containsRedactionMarker()` and `redactionMatchers()` in core, replacing four separate answers to
  the same question: given a string about to be written to a column, sent in a request body or stored
  in a secret, does it carry the text a `SensitiveString` renders as? `sensitive-http` derived its
  answer from the policy registry, `sensitive-typeorm` and `sensitive-drizzle` each shipped a narrower
  copy of that derivation, and `sensitive-secrets/write` used a hardcoded `[REDACTED:`. Core owns the
  format, so the detector lives there and the four call it.

  Two gaps close, both in the database packages and both security-relevant.

  **`markerPattern` was ignored.** Core declares it on `SensitivityPolicy` for a policy whose redaction
  varies with the value, `deterministicRedaction()` sets it, and core's own documentation for the field
  names the http guard as its consumer. The two copies written for a database did not read it, so a
  deployment using deterministic redaction had a marker check in front of its columns that could not
  recognise its own markers.

  **A marker for an unregistered class went unrecognised.** Both copies enumerated the registry and
  looked for `[REDACTED:${klass}]` per class. For a reader that is the ordinary case rather than an
  edge one: the column was written by an older release, or by a service that registered a class this
  process does not have. The detector matches the `[REDACTED:` prefix, which covers those, and also
  catches a marker that a composed transformer altered without destroying.

  `policyRegistryVersion()` is new and exported. The memo is keyed on it rather than on the set of
  registered class names, because an `overwrite` re-registration replaces a policy's `redact` while
  leaving the names identical, and both copies kept answering from the previous policy until something
  else changed.

  `sensitive-typeorm` and `sensitive-drizzle` no longer export `redactionMarkers` or
  `resetMarkerCache`; they re-export core's `redactionMatchers` and `resetRedactionMarkerCache`
  instead. `redactionMatchers()` returns `(string | RegExp)[]` rather than a `Set<string>`, since a
  `markerPattern` is a pattern.

- 2c5bd7f: Three fixes from reviewing the extracted layer, one of them a leak that existed in
  `sensitive-typeorm` before the extraction and was carried into the shared code.

  **A nested driver error that would not take the censor in place was returned with its plaintext.**
  `sanitizeQueryError` censors the parameter property on the error and on any nested one a shape
  names, and falls back to a copy of the outer error when a property will not move. That copy carried
  the nested error across by descriptor, so a frozen `driverError`, or one whose parameter property is
  a non-configurable accessor, ended up on the returned error with the original values still on it.
  The outer error reads as sanitized, which makes this the worst of the three possible outcomes rather
  than a partial fix. A censored copy of the nested error now goes onto the outer copy. Neither
  package's fixtures had a nested error that resists a write, which is why neither suite saw it.

  **The total-failure path dropped a message that was safe to keep.** When everything else fails,
  `sanitizeQueryError` returns a minimal error. For a shape that declares no `sanitizeMessage`, which
  is a measurement that the ORM's message carries no value rather than a default, the original message
  and stack are the diagnosis and are now carried across. This restores what `sensitive-typeorm` did
  before the extraction.

  **The recovery path could throw from the function whose contract is that it does not.** The `catch`
  that produces the minimal error read `message`, `name` and `stack` as plain properties, so a
  throwing getter there escaped `sanitizeQueryError` entirely, at the one moment the contract is being
  relied on. Every read in that path is now guarded individually, so a single hostile property costs
  only that property rather than the whole recovery, and the path as a whole is guarded again beneath
  that. Carried in from `sensitive-typeorm`, where the same three reads were unguarded.

  **The Drizzle logger scanned each statement twice.** `touchesClassifiedColumn` called the shared
  predicate once per column set, and the shared predicate scans the statement for identifiers. It now
  scans once and checks both sets against the one result, which is what that package's README already
  claimed. This is on the path that runs for every query the process makes.

  Two README claims are corrected to match the code. The TypeORM composition section said the write
  refusal "does not catch that and cannot" for a reversed transformer array; since the marker detector
  moved to core it matches the `[REDACTED:` prefix, so it does catch a transform that leaves the prefix
  intact and still cannot catch one that destroys it. Both halves are now asserted. The Drizzle cost
  section described the marker memo as keyed on the registered class list, which is no longer how it
  works.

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
- Updated dependencies [2c5bd7f]
- Updated dependencies [1c87ee4]
- Updated dependencies [635b4c2]
- Updated dependencies [59ace7a]
- Updated dependencies [f67efd7]
- Updated dependencies [48f6213]
- Updated dependencies [29c6f87]
  - @platform-sec/sensitive-string-core@0.6.0
  - @platform-sec/sensitive-string-scrub@0.2.0
  - @platform-sec/sensitive-string-data@0.2.0
