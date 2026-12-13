# Repository Guidelines

## Project Structure & Module Organization

This is a pnpm workspace for Node.js 22.12+ and TypeScript. Packages live under `packages/`:

- `packages/sensitive-core/src/` contains the redaction, policy, context, and wrapping APIs.
  `destination.ts` is the recipient half of the raw-value gate: a value constructed with
  `destinations` is revealed only under a context whose `tags.sink` and `tags.host` name a sink or
  host it allows, and the integrations that reveal toward a socket or a driver already write those
  tags, so a new one must write them from the real destination or every bound value refuses it.
  `wrap.ts` holds two bulk entries and they answer different payloads: `wrapSensitiveByPath` for a
  shape the caller knows, `wrapSensitiveByClassification` for a bag whose keys the caller does not
  choose, where a `fallback` wraps the key nobody named instead of missing it.
  `probe.ts` holds the guarded reads every walk uses against objects it did not create: an arbitrary
  object controls the tag read, the prototype read, `has`, `toJSON`, `ownKeys`,
  `getOwnPropertyDescriptor`, every enumerable getter, `toString`, and behind a Proxy the iteration
  of a Map, Set or array and every method of a Date, and a throw from any of them used to take the
  redaction down with it. `src/__tests__/hostile-objects.test.ts` drives every one
  of those hooks against every walk; extend that table rather than assuming it is complete, because
  each of the three rounds of this defect was found by widening it and none by reading the code.
  `sealing.ts` (`{ sealed: true }`, `setSealing()`, `SensitiveString.fromBuffer()`) holds the value
  as AES-256-GCM ciphertext in a `Buffer`. It is not encryption at rest, since the key lives in the
  same process. `revealBytes()` and `equals()` leave no plaintext behind, but every string-returning
  `reveal()` of a sealed value leaves one copy that GC never removes, so seal a credential loaded
  once, not a value wrapped per request. `klass` and `label` are bound into the GCM additional data,
  and the redacted rendering is fixed at construction. `hygiene.ts`'s `clear()` drops the library's
  reference and does not zero a string. `redaction-observer.ts` fires from the private `#render`,
  the one emission point. `dev-mode.ts` costs production a single `enabled` check.
- `packages/sensitive-zod/src/` contains the Zod integration and depends on the core package.
- `packages/sensitive-testing/src/` contains the test utilities: canary secrets, leak and redaction
  assertions, matchers, and audit mocks. It depends on the core package and on no test framework.
- `packages/sensitive-decorators/src/` contains the framework-agnostic Stage 3 decorators:
  `@Sensitive` for auto-accessor fields and `@WithRevealContext` for methods. It depends only on
  the core package and compiles under the root `tsconfig.json`, which leaves `experimentalDecorators`
  off. It shares two decorator names with `sensitive-nestjs` and no code, because the two decorator
  models cannot be compiled together.
- `packages/sensitive-nestjs/src/` contains the NestJS integration: the `@Sensitive` DTO decorator,
  the transform pipe, the context and response interceptors, and the parameter decorators. It is the
  one package compiled with `experimentalDecorators` and `emitDecoratorMetadata`, which NestJS
  requires, so it is excluded from the root `tsconfig.json` program and checked through its own
  `tsconfig.json` instead. Its tests compile through swc rather than esbuild, because esbuild emits
  no decorator metadata and NestJS needs `design:paramtypes` to tell a pipe which DTO class a
  parameter has; `vitest.config.ts` scopes that transform to this package.
- `packages/sensitive-express/src/` contains the Express integration: `sensitiveBody`,
  `sensitiveHeaders`, `sensitiveContext`, `sensitiveResponseFilter`, and `stripParseErrorBody`. It
  depends on the core package and on Express as peers, and compiles under the root
  `tsconfig.json`. Its suite runs against Express 5, plus a smoke test against Express 4 through the
  `express4` devDependency alias. That alias's ambient typings live in `packages/sensitive-express/types/`
  rather than under `src`, because `.gitignore` and `pnpm clean` both treat a declaration file under a
  package's `src` as build output.
- `packages/sensitive-prisma/src/` contains the Prisma integration: `sensitiveExtension`,
  `sensitiveInput` and `wrapRows`. Reads are a Prisma `result` extension, which is why relations and
  result types come from Prisma rather than from a walk here. Writes are not, and cannot be:
  `applyQueryExtensions` calls `deepCloneArgs` before any query hook, and that copy reproduces only
  the types Prisma knows, rebuilding every other class instance from a `for...in` copy that cannot
  reach an ES `#private` field. A `SensitiveString` in `data` is already `{ klass, label }` with no
  value by the time a hook sees it, so `sensitiveInput()` reveals at the call site and the query hook
  refuses whatever still arrives flattened. `guard.ts` is that recogniser. The hook does unwrap the
  `values` of a `$queryRaw` or `$executeRaw` template, which the copy passes by reference.
  `schema.ts` is the other half of failing loudly: neither TypeScript nor Prisma catches a typo in a
  configured model or column name, so the extension uses `defineExtension`'s callback form to check
  the names against the client it is applied to. Model names come from the client's own properties;
  column names come from `_runtimeDataModel`, which is internal, so the reader degrades to
  model-only checking rather than throwing and `schema.test.ts` asserts it still finds the test
  schema. See
  `scratch/docs/adrs/ADR-003-prisma-writes-unwrap-at-the-call-site.md`. Its suite runs against a real
  generated client over in-memory SQLite: `prisma/schema.prisma` is the test schema, and the client it
  generates lands in `packages/sensitive-prisma/generated/`, which is gitignored, excluded from the
  root `tsconfig.json` and the lint config, and regenerated by the package's `prepare`, `build` and
  `test` scripts, so `pnpm install` is enough to make the suite runnable.
- `packages/sensitive-typeorm/src/` contains the TypeORM integration: `defineSchema`,
  `sensitiveColumn`, `guardParameters`, `sensitiveLogger`, `sanitizeQueryFailedError` and
  `hydrateRaw`. Reads and writes are one `ValueTransformer`, and the thing to know before editing
  anything here is that **the transformer is not called for a query builder's named parameter**:
  `u.email = :e` is a SQL fragment and `:e` is a name, so there is no `ColumnMetadata` to consult and
  the instance goes to the driver, where `better-sqlite3` throws but `pg` and `mysql2` bind a
  redaction marker and the query silently matches nothing. `guard.ts` is the answer, and it wraps
  `createQueryRunner` on the `DataSource` because that is the only seam that sees the parameter map.
  Three things there are load bearing and each was got wrong first. The wrapper has to be idempotent
  per runner, since the SQLite family caches one query runner and returns it from every call while
  `pg` builds a fresh one, so a missing marker would layer the wrapper once per query and only ever
  show up on SQLite. It has to check the **named parameter map** as well as the positional array,
  because `ds.query(sql, { e: value })` hands the runner that object unchanged and `better-sqlite3`
  rejects named placeholders, so an array-only check looks correct on the driver you develop against.
  And the uninstall flips a shared flag rather than restoring each runner, because a guard that
  remembered runners in order to restore them keeps every query runner the process ever made alive,
  which on `pg` is one per query. It imports no driver and no `typeorm` at
  runtime: every TypeORM type it reads is restated structurally, which is also what keeps it correct
  in a process holding two copies of the ORM. Three more modules cover the plaintext a transformer
  cannot reach: `logger.ts` for the query log, `sanitize.ts` for `QueryFailedError.parameters`, and
  an unconditional cache refusal in `schema.ts`, because `cache: true` stores both the pre-transform
  rows and the revealed predicate values in a second table. `schema.check()` has a fourth drift direction that is easy to read as
  optional and is not: an exact `fields` entry that no column matches is dead configuration, and it
  is the failure that looks most like success, because nothing is wrapped and nothing says so. That
  is the same class of defect ADR-003 records for `sensitive-prisma`, found there by a review pass
  after the first commit and here by one too. `operation` in the audit tags is always
  `'unknown'` and cannot be anything else; do not add a stack read to fix that. Its suite runs
  against a real in-memory SQLite database rather than a mock, deliberately, because the whole
  finding is that the three drivers disagree about what to do with an object and a mock would agree
  with whichever one it was written against; `src/__tests__/driver-bypass.test.ts` exercises `pg` and
  `mysql2` through the functions that do the binding, which is why both are devDependencies and why
  `types/pg-utils.d.ts` exists. See
  `scratch/docs/adrs/ADR-004-typeorm-needs-a-guard-the-transformer-cannot-be.md`.
- `packages/sensitive-drizzle/src/` contains the Drizzle integration: the column factories in
  `pg.ts`, `mysql.ts` and `sqlite.ts`, and `sensitiveLogger`, `checkSchema`, `sanitizeQueryError` and
  `hydrateRawRows` at the root. Reads and writes are one `customType` mapping, shared across the
  three dialects by `column.ts`, and it covers far more of this ORM than the TypeORM transformer
  covers of that one. The thing to know before editing anything here is that **the logger is the
  parameter guard**, not a diagnostic. Two paths reach the driver without a column behind them, a
  value interpolated into a `sql` template and a prepared statement whose predicate is
  `eq(col, sql.placeholder('x'))`, and `logQuery(sql, params)` is the only seam that sees a
  statement's parameters after the placeholders are filled and before the driver runs. Do not move
  the guard to `session.prepareQuery`: it is the obvious place, it matches `sensitive-typeorm`, and
  it is wrong twice, because a placeholder's value does not exist yet at that point and because
  `node-postgres` builds a fresh session for a transaction on a pool, so a wrapper there is invisible
  to everything inside `db.transaction()` and a suite written on `better-sqlite3` would never show
  it. For the same reason the logger cannot be installed after construction. `sanitize.ts` covers
  `DrizzleQueryError`, which carries the revealed parameters three times: `params`, `message`, and
  the header of `stack`, which V8 composes once at construction, so rewriting the message alone moves
  the leak rather than removing it. `checkSchema` reads a column's classification by running its own
  `mapFromDriverValue` over a sentinel rather than by reaching for the `customType` parameters
  Drizzle keeps in TypeScript-private fields, and it reads the session off `db.session` rather than
  `db._.session`, which is in the published type and not populated at runtime. The root entry point
  imports no `drizzle-orm` at all, asserted by a test, so only the three dialect files do. See
  `scratch/docs/adrs/ADR-005-drizzle-the-logger-is-the-parameter-guard.md`.
- `packages/sensitive-scrub/src/` contains the shared layer under the error tracking and APM
  integrations: the staged payload walk over `redactCopy`, `DEFAULT_DENY_KEYS` and its matcher, the
  never-throw wrapper, and the canary harness vendor suites import from `./testing`. It has no
  third-party runtime dependencies and takes the core package as a peer, because structural
  redaction is `instanceof` checks and two copies of core make them all miss.
- `packages/sensitive-sentry/src/` contains the Sentry integration: `withSensitiveScrubbing`, which
  composes all six of the SDK's `before*` hooks and appends an integration whose `setup()` registers
  the scope event processor, plus `recommendedDataCollection` and the Sentry-shaped payload paths. It
  takes core, `sensitive-scrub`, and `@sentry/node` as peers, and its suite drives the real SDK to a
  capturing transport rather than mocking it.
- `packages/sensitive-secrets/src/` contains the shared layer under the secrets manager
  integrations: the `SecretSource` interface, the classification policy over core's
  `ClassificationSpec`, the decode guard that keeps a payload out of a `SyntaxError`, the label rule,
  the instance cache with single-flight and TTL alignment, the file watcher, the reference pattern,
  and the sweep harness provider suites import from `./testing`. A reference is minted from the
  record a read returned rather than from a value, because a derived instance would inherit
  provenance and a label deliberately does not name the store; resolving one is `get` plus an
  authorization decision, so `createReferenceResolver` denies by default and every refusal keeps the
  sender's path out of the message. The write guard is a separate entry point, `./write`, so
  an application that only reads never loads it. It has no third-party runtime dependencies and
  takes the core package as a peer.
- `packages/sensitive-env/src/` contains the shared loader under the config and environment
  integrations: the `EnvSpec` over core's `ClassificationSpec`, the opt-in `commonSecretNameRules`
  pack, `wrapFlat` by exact key and `wrapTree` over core's path walker, the `util.parseEnv` wrapper
  with its dropped-line report, deletion from `process.env` with the `/proc/self/environ` name check
  that says what deletion cannot reach, `toChildEnv` with the marker guard, and the canary harness
  the `envalid` suite imports from `./testing`. It has no third-party runtime dependencies and takes
  the core package as a peer. It dev-depends on convict, node-config, dotenv and dotenv-expand with
  no peer or runtime relationship to any of them, so that the third-party pins in
  `src/__tests__/third-party-pins.test.ts` actually run: those three libraries are recipes in the
  README rather than packages, because dotenv holds nothing to wrap and the other two clone their
  trees on read.
- `packages/sensitive-envalid/src/` contains the envalid integration: `makeSensitiveValidator` over
  envalid's own `makeValidator` so the class survives into the inferred type, the four
  construction-time refusals (`default`, `devDefault`, `testDefault` and `choices`, each of which
  quietly does the wrong thing), and `cleanEnvSafe`, whose reporter rebuilds envalid's aggregate
  report without the raw input every built-in validator embeds in it and throws instead of calling
  `process.exit`. It takes core, `sensitive-env` and `envalid` as peers.
- `packages/sensitive-vault/src/` contains the Vault and OpenBao source: the KV v1 and v2 wire
  shapes, the `lease_duration` converter, dynamic secret leases, response wrapping, and the flavor
  flag with its divergence table. It takes core and `sensitive-secrets` as peers and has no vendor
  SDK, because the API surface it needs is a handful of endpoints over `fetch`. Its unit suite runs
  against a fake transport; `src/__tests__/live.test.ts` skips itself unless `VAULT_ADDR` and
  `VAULT_TOKEN` are set, and the `vault-compat` CI job runs it against Vault and OpenBao containers.
- `packages/sensitive-aws-secrets/src/`, `packages/sensitive-azure-keyvault/src/`,
  `packages/sensitive-gcp-secrets/src/` and `packages/sensitive-oci-vault/src/` contain the four
  cloud secrets manager sources. Each is an `index.ts`, a `source.ts` and a wire-shape module, which
  is the point of the shared layer. All four take core and `sensitive-secrets` as peers. Only
  `aws-secrets` imports its vendor SDK at run time, because AWS v3 dispatches through command
  objects that have to be constructed; the other three declare theirs as a types-only peer, so their
  built output contains no vendor import and their fixtures are still typed as the SDK's own
  response types.
- `packages/sensitive-k8s/src/` contains the Kubernetes source: the API read path, the built-in
  classification specs per Secret type, the unconditional annotation strip, the bound service
  account token decode, and `K8sMountedSource` over the shared file watcher. Its unit suite runs
  against typed fixtures; `src/__tests__/live.test.ts` skips itself unless `K8S_KUBECONFIG` is set,
  and the `secrets-live` CI job runs it against a k3s container.
- `packages/sensitive-sops/src/` contains the SOPS source: the subprocess boundary, the age key that
  reaches the child's environment and never the parent's, classification derived from the `ENC[`
  markers in the ciphertext, and `decryptAge` behind its own `./age` entry point. Its unit suite
  runs against `src/__tests__/fake-sops.mjs`, a stand-in binary; `src/__tests__/live.test.ts` skips
  itself unless the real `sops` is on `PATH` or named by `SOPS_BINARY`.
- `packages/sensitive-doppler/src/` and `packages/sensitive-infisical/src/` contain the two
  REST-only secret sources. Neither has a vendor SDK or any third-party runtime dependency: one
  endpoint over `fetch` each, with the transport interface exported. Neither has a live tier, and
  both READMEs say so.
- `packages/sensitive-http/src/` contains the shared layer under the HTTP client integrations: the one
  reveal walker and the `ScrubPlan` it records, the marker guard in its literal, percent-encoded and
  base64 forms, the auth header descriptors, the scrub for both settlement paths, the redirect host
  policy and the URL scheme check, the response decoder, and the per-attempt context builder. The
  recording server every client suite asserts bytes against is a separate entry point, `./testing`.
  It has no third-party runtime dependencies and takes the core package as a peer. Two modules,
  `reveal.ts` and `auth.ts`, are the only places in the whole row that call `reveal()`;
  `src/__tests__/no-bypass.test.ts` is a source scan that keeps that true across all six packages,
  so a reviewer checks the property by reading two files rather than sixty.
- `packages/sensitive-axios/src/`, `packages/sensitive-got/src/`, `packages/sensitive-ky/src/`,
  `packages/sensitive-fetch/src/` and `packages/sensitive-undici/src/` contain the five client
  wrappers. Each is an `index.ts`, a `client.ts` and a `scrub.ts` holding that client's property
  list, which is the point of the shared layer. All five take core and `sensitive-http` as peers,
  plus their client where there is one; `sensitive-fetch` has no third-party peer at all because
  Node 22 provides `fetch`. The wrapper owns the call rather than installing a hook, because the
  clients disagree about which half of a request a hook can still reach and because the measured
  damage is after the send, where no hook runs. Two of the scrubs drop a request object rather than
  rewriting it: a Node `ClientRequest` keeps the outgoing header block in `_header` and a
  `kOutHeaders` symbol that no supported API reaches, and that is deliberate, conditional on the
  request having carried a sensitive value, and documented in both READMEs. The got suite covers both
  peer majors through the `got14` devDependency alias, whose ambient typings live in
  `packages/sensitive-got/types/` for the same reason the Express 4 ones do. Each client suite
  asserts the **bare** client's behaviour before the wrapper's, so the suite records the leak it is
  compensating for and fails if a client ever fixes it; the `http-client-compat` CI job runs the same
  suites against the latest client releases rather than the lockfile pins, which is what turns them
  into regression tests against the clients. `packages/sensitive-http/src/testing.test.ts` tests the
  recording server itself, because a harness that silently drops a header would make every canary
  assertion in six packages pass for the wrong reason.
- `packages/sensitive-llm/src/` contains the LLM row: `sendToExternal`, which is the first and only
  reader of `advisory.allowSendToExternal` and the one export in the package that returns a raw
  string; `createPromptScrubber` over `sensitive-scrub`'s walk plus one extra pass for prose
  positions; and keyed entity handles with their per-request reverse map. It takes core and
  `sensitive-scrub` as peers and has no third-party runtime dependency and no provider SDK, not even
  a dev one. Two things about it are easy to get wrong on a later edit. It **throws** on an internal
  failure rather than using `guardedScrub`, because a stub prompt is a paid request answering a
  question nobody asked and a caller cannot tell it from a real one. And `src/shapes.ts` is the one
  file whose contents are claims about somebody else's schema: every shape carries `verified: false`
  because none was measured against an installed SDK, and a shape that ever becomes `true` records
  the SDK version in its `schema` field. `src/__tests__/llm-security.test.ts` drives every export off
  the module's own export list, so a new export cannot arrive without canary coverage, and it asserts
  a canary is **present** after scrubbing a prose position, which is the documented gap rather than a
  bug.
- `packages/sensitive-metrics/src/` contains the metrics collector and its two exporters. The
  collector **subscribes** to core's `observeRedactions()`; it is not registered on the
  `SensitiveString` class, and there is no process-global collector, so rule R6 does not apply to it
  and two collectors are two independent sets of numbers. It has no third-party runtime dependency:
  StatsD goes out over `node:dgram` and `node:net`. Four things are easy to get wrong on a later
  edit. The three counters have three different coverages, so a dashboard that divides one into
  another measures the wiring rather than the system, and `sensitive_redactions_total` covers **this
  isolate** rather than the process, which silently inverts the headline number for an application
  whose real work is in a worker pool. Every accumulator keyed on a label value is built on a null
  prototype, because a label of `toString` or `__proto__` otherwise reads or rewrites the prototype.
  Caller-supplied dimension values are truncated at ingest rather than in an exporter, so the
  truncated value is the series identity and no exporter can be handed two series that render
  identically. And `DIMENSION_NAMES` in `types.ts` is one list read by both the collector that emits
  the dimensions and the Prometheus exporter that must refuse a `defaultLabels` entry shadowing one,
  since a series carrying a label name twice is a scrape the server rejects whole. See
  `scratch/docs/adrs/ADR-010-metrics-collection-implementation-deltas.md`.
- `packages/sensitive-eslint-plugin/src/` contains the ESLint rules, their presets, and the
  parser-agnostic AST helpers they share. It has no dependencies, not even on the core package, and
  not on `typescript`: seven rules read syntax only, and the two that need types reach the checker
  structurally through `parserServices`, which whoever configured type-aware linting already built.
  Those two carry `meta.docs.requiresTypeChecking`, which is what `configs.ts` splits the presets on
  and what keeps them out of a preset that runs over plain JavaScript. Their suites lint inside
  `src/__tests__/fixtures/`, a throwaway project whose `file.ts` exists only so the parser has a
  program member to replace. Each rule's user-facing documentation is in
  `packages/sensitive-eslint-plugin/docs/rules/`.
- Tests are colocated as `*.test.ts`; larger adversarial suites live in `src/__tests__/`.
- `examples/` contains checked TypeScript usage examples. Shared compiler and test settings are in `tsconfig.base.json` and `vitest.config.ts`; CI and supply-chain automation live in `.github/`.

Generated `dist/`, coverage, CodeQL, and scratch artifacts must not be committed.

## Build, Test, and Development Commands

Use pnpm 9. `packageManager` in the root `package.json` pins `pnpm@9.0.0`, and with corepack
enabled (`corepack enable`) the `pnpm` command runs that version. Nothing rejects `npm install`, so
do not run it here.

- `pnpm install --frozen-lockfile` installs the exact dependency graph.
- `pnpm build` compiles every workspace package to its `dist/` directory.
- `pnpm typecheck` type-checks packages and examples together, apart from `sensitive-nestjs`; that
  one is checked with `pnpm --filter @platform-sec/sensitive-string-nestjs exec tsc --noEmit`. This
  is what runs the `.test-d.ts` seam checks, which `vitest` does not collect and a package build
  excludes, so an integration claiming to cover a vendor's hooks fails here when the vendor adds one.
- `pnpm test` runs the Vitest suite once; `pnpm test:watch` supports local iteration. A suite that
  imports another workspace package by name resolves it through that package's `exports` map, so it
  runs against `dist` rather than source: build before running one of those, or a change to the
  dependency is invisible to the tests that exercise it. Colocated tests that import by relative
  path are unaffected, with one exception inside core: the worker fixtures under
  `packages/sensitive-core/src/__tests__/fixtures/` are `.mjs` files started in a real `Worker` or
  a forked child, where Vitest's transform cannot reach, so they import the package by name and run
  against core's own `dist`; `worker-boundary.test.ts` refuses to start without it and says why.
  This also decides whether a check that a test guards what it claims means
  anything: breaking the dependency on purpose and rerunning proves nothing without the rebuild,
  because the run still exercises the old `dist`, passes, and leaves a vacuous test looking exactly
  like a load bearing one.
- Run the HTTP row's suites from the repo root, with `pnpm test` or with `pnpm exec vitest run`
  naming the package directories. `no-bypass.test.ts` resolves source paths from the process cwd,
  so `pnpm --filter` on the http package fails it with ENOENT on a doubled
  `packages/sensitive-http/packages/...` path. That is an invocation artefact, not a regression.
- `pnpm verify` runs every check CI gates a push on, with `CI=true` as CI sets it, and the pre-push
  hook in `.githooks` runs it. For a failure only CI shows, rerun the suite locally with `CI=true`
  before suspecting runners or caches: typescript-eslint switches to single-run programs under it.
  Push CI pins Node through `.nvmrc` and `NODE_24`, while the nightly run floats, so a Node release
  breaks the nightly first. Push CI floated before the pin, which is how 22.16.0's rewrite of
  `util.parseEnv` turned it red with no commit.
- The `http-client-compat` job installs `axios@latest`, `got@latest`, `ky@latest` and
  `undici@latest` over the lockfile and reruns the six HTTP client suites. It is informational, like
  the two live tiers, and it writes the resolved versions into the run summary so the measurement
  tables in `packages/sensitive-http/README.md` can say which versions they last held for.
- A provider package's unit suite runs against fixtures and never a live service. Four of them have
  a second tier under `src/__tests__/live.test.ts`, each self-skipping on an environment variable:
  `sensitive-vault` (`VAULT_ADDR`), `sensitive-k8s` (`K8S_KUBECONFIG`), `sensitive-sops`
  (`SOPS_BINARY` or `sops` on `PATH`) and `sensitive-aws-secrets` (`AWS_SECRETS_ENDPOINT`, an
  emulator). A fixture written from a design document tests the document rather than the provider,
  which is how four defects in this row reached a passing unit suite; the live tiers are what catch
  that class, so run them before trusting a wire-shape change.
- `pnpm build` is also what type-checks a package's own emit. Vitest transforms TypeScript with
  esbuild, which strips types without checking them, so a type error can pass the suite and fail the
  build.
- `pnpm test:coverage` writes V8 text, JSON, and HTML coverage reports. It excludes
  `src/__benchmarks__`, which is source under `src` that would otherwise be counted as uncovered
  library code.
- `pnpm bench` runs the performance benchmarks through `vitest.bench.config.ts`. They live in
  `packages/*/src/__benchmarks__/*.bench.ts`, are excluded from every package build so they ship
  nowhere, and take several minutes. Like the timing analysis they measure the wall clock, so they
  gate nothing; a benchmark is written with a control in its `describe` group, because the ratio
  between the two is what carries across machines while the absolute figures do not. Traps that
  have each produced a plausible wrong number:
  - `bench(name, fn, opts)` hands `opts` to tinybench's `Bench`, so `setup`/`teardown` run and
    `beforeAll`/`beforeEach` are silently ignored. Install per-task state in `setup` and undo it in
    `teardown`, since bench files can share a worker.
  - `bench()` only registers, so code below the registrations runs before any body. Never put
    cleanup at module scope. A summary reading `NaNx faster than` means the body threw, usually
    for that reason.
  - Time each payload size in its own process: sizes run back to back share a call site and a heap,
    which once inflated a 1 KB case 15x.
  - `vitest bench` reads about 2x a warmed tight loop for the same work, so quote ratios. A single
    addition to the raw-value gate (about 20 ns) is below tinybench's 80 to 95 ns floor: price it
    by timing a tight loop over two copies of core's `dist`, one with the call commented out,
    interleaved, median of a dozen rounds.
- `pnpm test:timing` runs the `*.timing.test.ts` suites (constant-time comparison, heap and
  `/proc/<pid>/mem` retention probes) through `vitest.timing.config.ts`. `pnpm test` excludes them
  and CI runs them with `continue-on-error`. Keep `--expose-gc` in the top-level `execArgv`: Vitest
  4 accepts and ignores it under `poolOptions`, so the flag never reaches the fork. A test that
  needs `global.gc` must skip when it is absent, never return early, or the run reports a pass for
  a measurement it never took. The memory scan also needs Linux, ptrace rights over a child and a
  built `dist`, and skips without them.
- `pnpm lint` runs type-aware ESLint; `pnpm lint:fix` applies safe fixes. Both set a 6 GB Node heap,
  because they need it: type-aware linting follows imports into the vendor type declarations, and the
  secrets manager providers pull in the AWS SDK, the Kubernetes client and the generated GCP
  protobuf definitions, the last of which is enormous. Without the larger heap the run is OOM-killed
  partway through on a 10 GB machine, and a killed lint looks like a passing one to any wrapper that
  reads the exit code of a pipeline rather than of ESLint itself. Expect several minutes. Reducing
  that cost, by scoping the typed rules so a package's lint program does not include every vendor
  graph, is worth doing and has not been done.
- `pnpm format` formats package TypeScript sources with Prettier.
- `pnpm check:packaging` loads every built package by its own name through both `require` and
  `import`, and checks that each path a manifest names exists and survives packing. Run it after
  `pnpm build`; the unit suite imports by relative path and never exercises a manifest.

Before opening a PR, run build, lint, tests, the root type-check, and the packaging check.

## Dependencies & Releases

[`RELEASING.md`](RELEASING.md) is the release process. What it does not say:

- The pinned pnpm 9.0.0 will not move a transitive dependency with `pnpm update -r` (even with
  `--depth Infinity`) or with `pnpm.overrides` alone. Set the override, delete the package's
  `packages:` and `snapshots:` entries from `pnpm-lock.yaml`, `pnpm install`, then remove the
  override and install again. Deleting the entries without an override resolves to the highest
  version in range, which can be a new major. A stale `~/.cache/pnpm` metadata cache can also hide
  new versions, which `--config.cache-dir=<tmp>` rules out.
- ESLint stays on 9 on purpose. ESLint 10 removes eslintrc, which ends the real-linter run of the
  plugin's `legacy-recommended` and `legacy-strict` presets (`lintLegacy` in
  `packages/sensitive-eslint-plugin/src/index.test.ts`). Moving is a maintainer decision: drop the
  legacy presets and raise the peer floor to `>=9`, or keep a pinned ESLint 9 for those tests.
- `updateInternalDependencies` in `.changeset/config.json` has no effect here: the experimental
  `updateInternalDependents: "out-of-range"` pair decides the cascade. A core minor therefore gives
  each dependent a patch that narrows its peer range. A new package authored at `0.1.0` with a
  `minor` changeset ships as `0.2.0`, and it should peer on the current core version, which
  Changesets rewrites before publishing.
- `changeset version` in the real tree rewrites dozens of tracked manifests and creates changelogs.
  Do not undo a trial run with `git checkout -- .`, which also reverts your own uncommitted work.
  Commit or copy the tree first.

## Coding Style & Naming Conventions

Write strict ES2022 TypeScript using NodeNext modules. Prettier enforces two-space indentation, single quotes, semicolons, trailing commas, and a 100-column width. Use `camelCase` for values/functions, `PascalCase` for types/classes, and kebab-case filenames such as `sensitive-string.ts`. Prefix intentionally unused parameters with `_`. Add JSDoc to public APIs.

## Testing & Security Guidelines

Use Vitest `describe`/`it` blocks and name files `*.test.ts`. New behavior requires positive, edge-case, and adversarial coverage; maintain the documented target above 90%. Sensitive-value tests must use a conspicuous `CANARY` value and assert that logs, errors, inspection, and serialization do not contain it. Preserve ES `#private` fields and default redaction. Treat changes to reveal, serialization, redaction rendering and its observers, policies, comparison, or context propagation as security-impacting.

Review rules for core, each enforced by a test that fails when the rule is broken:

- Dev mode and memory hygiene sit in the raw-value gate. Dev mode can render part of a value, and
  the snapshot `clear()` takes is a rendering that outlives its value.
- A new `'safe'` reader must answer a sealed value without decrypting (`sealing-security.test.ts`).
  A new deriving method must route through `#derived`, or it hands back a plaintext copy of a
  sealed value.
- A new renderer must go through `#render`, and a walker must render through
  `renderStructureRedaction` rather than `String(value)`, which is an overridable `toString`
  (`redaction-observer-security.test.ts`).
- A new exposing operation must reach the value through the gate, or it is a reveal toward nowhere
  that destination binding never checks (`destination-security.test.ts`).
- Classification wrapping decides from key names, never values. A change that makes the walk skip
  a leaf, an array element or a dotted key is under-protection that fails silently.

Traps that have each shipped behind a green suite:

- **A test is trusted once reverting its fix turns it red.** Rebuild first (see `pnpm test`). Where
  a guard is layered, revert the inner layer alone with a fixture whose partial success is visible.
  Pick mutations from the invariants rather than the diff: a mutation that survives everything is
  often an invariant nothing asserts.
- **An explicit context replaces the ambient one.** `reveal(ctx)` does not merge, so an integration
  passing a literal `{ name, reason, tags }` silences the application's `auditReveal`. Build it with
  `createChildContext()` and test that a hook installed through `withRevealContext` still fires, as
  `packages/sensitive-llm/src/external.test.ts` does.
- **`Error.stack` is a lazy accessor.** V8 formats it on first read from whatever `message` says
  then, so a sanitizer that rewrites only `message` (or reads `stack` through a descriptor's
  `value`) passes a test that reads `stack` afterwards and leaks whenever a logger read it first.
  Read `stack` through the getter before moving `message`, replace the message text inside it rather
  than splitting at the first frame, and read `error.stack` before sanitizing in the test.
  `packages/sensitive-data/src/driver-error.ts` is the reference.
- **A process-global preference must not decide an invariant that closes a bypass.** Sealing's
  `strict` flag once reached the derivation path, so `strict: false` could re-open `map(v => v)`.
  When one flag reaches two call sites, give each its own answer, name the parameter for the
  outcome, and test with the permissive flag set and the failure forced.
- **Enumerating guards fail on new API by design.** `reveal-budget-security.test.ts` filters
  `SensitiveString.prototype` names by pattern and `error-taxonomy.test.ts` needs a `SAMPLES` row
  per `*Error` export. Add the new name to the expected list plus a positive assertion of what the
  guard protects. Never widen the regex or drop the assertion.
- **One driver tests one shape.** An integration suite runs on one driver, so every shape branch is
  tested only for that driver's shapes. Handle every arm of the vendor's declared union (TypeORM's
  `any[] | ObjectLiteral`), call the vendor's binding function directly where its driver cannot run
  (`driver-bypass.test.ts`), and distrust a resource-count or heap assertion on a single-instance
  driver.
- **Probe a new integration's vendor before designing on it**, for reachability as well as
  behaviour: a hook can run where core cannot be bundled (Temporal's workflow isolate bans
  `node:async_hooks` and `node:crypto`), or on a vendored instance the application cannot reach
  (Trigger.dev's own superjson). Test a design's "this fails loudly" claims hardest.
- **Heap retention.** Use `rss` or `v8.getHeapSpaceStatistics()`, not `used_heap_size` or
  `heapUsed`, which missed a live 32 MB string. Build fixtures inside a function that has returned,
  from `crypto.randomBytes(n).toString('hex')` rather than the lazy `'x'.repeat(n)`, and always run
  a control that holds nothing and must read freed. A snapshot needle for a concatenated string is
  `Buffer.concat` of its operands, because `Buffer.from` on the cons string flattens it into the
  heap.

## Commits & Pull Requests

History follows Conventional Commits, commonly scoped: `feat(core): ...`, `fix(zod): ...`, `test(core): ...`; append `!` for breaking changes. Keep commits focused. PRs should describe intent and security impact, link relevant issues, list verification commands, and add tests. Update README/JSDoc for public APIs and `CHANGELOG.md` for user-visible changes. Security-impacting changes require maintainer review; report vulnerabilities privately rather than in public issues.
