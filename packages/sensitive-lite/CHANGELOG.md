# @platform-sec/sensitive-string-lite

## 0.8.0

No changes in this release.

## 0.7.0

### Minor Changes

- f05d734: Add `bindSensitive(cls, options)`, which binds a class declared as `class X extends Sensitive` the
  way `createSensitive()` binds the class it makes, and `registryPolicies` and `sensitiveStringOptions`,
  which give such a class the live policy registry and `SensitiveString`'s options. `SensitiveString`
  is bound this way and is unchanged.
- 34b0231: The package's own constraints are guards now: revocation, the expiry, the reveal limits,
  `restrictions`, `destinations` and `releasedBy` run as guards of reserved kinds, ahead of every other
  guard in their slot, and `guardsOf()` lists them. `revocationGuardKind`, `ttlGuardKind`, `budgetGuardKind`,
  `environmentGuardKind`, `destinationGuardKind` and `releaseGuardKind` are exported from the lite package's subpaths,
  with `ttlGuard()`, `budgetGuard()`, `environmentGuard()`, `destinationGuard()` and `releaseGuard()`,
  for a class from `createSensitive()`. `SensitiveString.deserialize()` now refuses a payload field no kind owns with
  `UnknownWireFieldError`, where it used to ignore one, including `maxReveals` and the renewal fields a
  payload was never allowed to set.
- 01414e9: A class from `createSensitive()` takes its constraints as guards alone, and refuses
  `SensitiveString`'s options for them (`ttl`, `maxReveals`, `revocationRegistry`, `restrictions`,
  `destinations`, `releasedBy` and the rest) with a `TypeError` naming the guard to use instead. Each
  is read by property, as `SensitiveString` reads it, so an option held as a getter, a non-enumerable
  or inherited property, or behind a Proxy is refused rather than dropped. Add
  `revocationGuard(registry)`, the spec of a revocation guard that checks a registry. `SensitiveString`
  is unchanged.
- 0c7ad4b: Add `createSensitive()`: a class bound to a frozen copy of its policies, unreachable by
  `registerPolicy()`, with `extend` for members or a constructor. Derivatives and rebuilt copies are
  built under the value's bound class with the base constructor alone, and `templateFor()`, `wrapFor()`
  and `workerFor()` make the builders for a class. A value derived from two bindings is refused before
  either is read. `SensitiveString` is now the base class `Sensitive` bound to the registry, with its
  signatures unchanged.
- aa3af6d: Add custom guards: `defineGuard()`, `guardsOf()`, `renewGuard()` and `policyOf()` in the lite
  package, and the `guards` option. A guard runs in one of seven gate slots whose order the library owns, after the
  built-in check of its slot. A refused read reaches neither the policy nor the audit hook, and
  `commit()` runs only after both. A value with a guard of a kind its class was not given refuses
  `serialize()` and the worker handoff rather than lose the guard on the wire. The built-in refusals now extend the new `GuardRefusal` and carry a
  `slot`, with their names, codes and fields unchanged.
- d9167ce: A class from `createSensitive()` reads no ambient context: its values are read under the context each
  call passes and no other, so `withRevealContext()` reaches them only through a function that fills the context for them: the
  root's `toWorkerPayload()` and `unwrapSensitiveByPath()`, and a `SensitiveString`'s `equals()` reading
  one as its operand. `SensitiveString` still fills
  a missing context from the ambient one in every member, and so do the root functions that take a
  context. A tag from `templateFor()` takes only its configured form, with `ctx` required, and
  `workerFor()` returns `fromWorkerPayload` alone, which forwards no ambient audit hook.
  `Sensitive.clear()` takes the context as a required argument, like the gated members.
- 7772944: Add guard kinds: `createSensitive({ kinds })` shapes each new value's guards from the policy and
  gives guards of a known kind a wire form for `serialize()` and the worker handoff. A class from the
  factory refuses a guard of a kind it was not given, a payload field no kind owns
  (`UnknownWireFieldError`), a policy field no kind reads, and kinds that collide.
  `UnserializableGuardError` carries `refused` and `to`.
- 2aea6f1: The operations are no longer members of the base class `Sensitive`, so a class from
  `createSensitive()` carries none of them: `mask()`, `hash()`, `hmac()`, `concat()`, `map()`,
  `reclassify()`, the string operations and the regex operations are functions of the value there,
  with the context required. `SensitiveString` keeps each as a member, unchanged.
- 34513de: Sealing is a storage a class is bound with rather than a branch inside the base class `Sensitive`.
  `SensitiveString` has it and behaves as before. A class from `createSensitive()` seals only when it is
  given `storage: sealedStorage`, and refuses `{ sealed: true }` and `fromBuffer()` otherwise.
- b7c58fb: Development mode, the redaction observers and memory hygiene are observers of a class rather than
  checks inside the base class `Sensitive`. `SensitiveString` has all three and behaves as before. A
  class from `createSensitive()` has none unless it is given them as `observers`: `devModeObserver`,
  `redactionValueObserver` and `memoryHygieneObserver`.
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

- 134574e: A copy of the lite package of another version throws `DuplicateCopyError` at load, naming both
  copies, since every copy shares its process-global state. A second copy of the same version loads,
  as a module reset, a hot reload or a bundler that emits the package into two files (Next.js does by
  default) makes one. A value from another copy or evaluation is refused with `ForeignCopyError`
  wherever it is handed in, instead of being taken for a plain object, and the message says how to
  load one copy. The
  redaction walkers render such a value as `[Unreadable]` rather than throw. Two copies of core that
  share one lite keep sharing their state, and a value of one passes the other's brand checks; a
  derivation that combines values of the two (`concat()`, a template tag, `hmac()` with a protected
  key) is refused, as for any two bindings.
- 4413e53: Bounds on input whose cost grew faster than its size, found by property tests. Each refuses input
  that was accepted before:

  - A label is a string of at most 256 characters. The constructor throws a `RangeError` for a
    longer one and a `TypeError` for one that is not a string, and `deserialize()` refuses a payload
    carrying either. `concat`, `hash`, `hmac`, `matchGroups` and a template with a `label` refuse a
    label they would compose past 256 characters before reading their sources, so the refusal
    audits and charges nothing.
  - `revokeByPattern()` refuses a pattern whose backtracking exceeds a budget of 16 bits: an unbounded
    quantifier counts 8, `?` 1, a range or an alternation the log2 of its choices, a fixed count
    nothing. Two unbounded quantifiers fit; three over overlapping atoms, as in `/^a.*-b.*-c.*$/`,
    took 1.1 to 2.0 s against one 256-character label. A backreference is refused.
  - `wrapSensitiveByClassification()` and `checkClassifiedFieldsWrapped()` throw a `TypeError` for a
    payload nested more than 64 levels deep, or for a string leaf whose dot path, indices included,
    is longer than 256 characters. A 478 KB body 60 levels deep under 4000-character keys took 6.1 s.
    A rule runs once per leaf against the path, so a rule quadratic in its input, as
    `/secret.*key/i` is against a path repeating `secret`, costs that per leaf: a 1.26 MB body of
    100 000 such leaves takes about 1 s. Anchor rules or match literals.
    A label function given to the wrap must return at most 256 characters.

- e63ff6e: A new package, `@platform-sec/sensitive-string-lite`, holds the base class `Sensitive` and everything
  built on it: `createSensitive()`, `bindSensitive()`, guards and guard kinds, observers, sealing, the
  operations as functions of a value, and the builders made for a class. Its root loads the class, the factory,
  the guard API and the errors the class raises itself, and nothing ambient; each feature is a subpath (`/ttl`, `/budget`, `/revocation`, `/environment`,
  `/destination`, `/release`, `/strings`, `/regex`, `/hash`, `/mask`, `/sealing`, `/dev-mode`,
  `/hygiene`, `/redaction-observer`, `/worker`, `/wrap`, `/template` and the rest), loaded only when
  imported. It reads no ambient reveal context and no policy registry unless a class is bound to one.
  The base class's constructor, `fromBuffer()` and `fromOptional()` take `ClassOptions`:
  `SensitiveOptions` (`guards` and `sealed`) with `SensitiveString`'s own options typed out, so a
  variable typed `SensitiveStringOptions` does not compile against them either. A class from
  `createSensitive()` given `options: sensitiveStringOptions` is typed to take `SensitiveString`'s
  options as well, on all three, and so is the subclass an `extend` beside the reader returns; a
  config held in a variable keeps that when written with `satisfies CreateSensitiveOptions` or
  annotated `CreateSensitiveWithOptions`. A config with an `extend` is written in the call or with
  `satisfies CreateSensitiveOptions<BoundClass>` (`CreateSensitiveWithOptions<BoundClass>` with the
  reader, or the subclass is typed as refusing the options), since a bare annotation would type its
  class as the base. A class bound with `bindSensitive()` and the reader declares
  `extends (Sensitive as SensitiveWithOptions)<C>` for the same. Every option of `createSensitive()`
  and `bindSensitive()` takes `undefined` as absent, `extend` included. `wrapFor(cls)` types its field
  options as the class's own (`OptionsOf<cls>`). `SensitiveString` declares a constructor that takes
  them, so its type is as it was in 0.6.1.

  `@platform-sec/sensitive-string-core` is `SensitiveString`, that class bound to the policy registry
  with every context optional, and it now declares the lite package as a peer dependency. Its root
  exports every name it exported before. The base class, the factory, the guard API and the kinds are
  imported from the lite package. The two are versioned together.

  An error from an operation names the operation as it is called (`mask: ...`, `matchAll requires ...`)
  rather than `SensitiveString.mask`, since a class of one's own has no such member. Development mode's
  stacks skip the template tags, the wrap helpers and the worker handoff as they skip the class.

- a491b5c: A class's label and pattern revocation lists are an object it is given: `createSensitive()` and
  `bindSensitive()` take `revocations`, a `Revocations` or `processRevocations`, beside
  `revocationGuardKind`. `SensitiveString` is bound with `processRevocations`, the lists `revokeByLabel()`
  and `revokeByPattern()` write, and behaves as before. A class given the kind and no lists is revoked by `revoke()`, a registry and
  a payload marked revoked, never by a label.
- 9377560: `ownOptions(options)`, from both roots: a copy of an options object holding only what its caller
  set, with a null prototype. Code that reads an option its caller usually leaves out
  (`options.allowInsecureTransport === true`, `options.endpoint ?? DEFAULT`) reads
  `Object.prototype` when the field is absent, so after a merge of untrusted JSON wrote
  `{"__proto__": {...}}` the attacker's value answers for every caller. Read through the copy, an
  unset field is `undefined`. Fields from a class prototype below `Object.prototype` are kept, each
  getter read once. The integrations read their options through it.
- 806b848: **Breaking for credentials.** `match()`, `matchGroups()`, `matchAll()`, `split()`, `replace()` and
  `replaceAll()` are partial queries now, governed by the policy's `allowPartialQueries` like
  `test()` and `startsWith()`, so a default `credential` refuses them before anything is read or
  audited. Each answered a content question the policy said a credential does not answer:
  `match(/^s/)` returned a match where `match(/^x/)` returned `null`, `split()` returned a different
  number of parts, and a guess replaced by nothing changed the result's length, whatever the type of
  the search argument. A `sensitive` value is unaffected, and a credential class whose policy sets
  `allowPartialQueries: true` keeps them. `substring()`, `slice()`, `charAt()` or `at()` followed by
  `equals()` still confirms a guessed prefix, or any one position, of a credential: comparing a
  credential is what `equals()` is for, and the README says so.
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

- 2ef7e92: **Breaking for untyped code.** The constructor, `fromOptional()` and `fromBuffer()` refuse an
  option no class reads with a `TypeError` naming it, for `SensitiveString` and for every class from
  `createSensitive()` or `bindSensitive()`. A misspelled `ttl` (`expiresIn`), a `destination` for
  `destinations`, or a field a spread carried in from elsewhere was ignored, so the value lacked a
  constraint its caller believed it had. TypeScript already rejected such a key in an object literal
  written in place, and not in a variable or a spread. Every string key below `Object.prototype` is
  checked, inherited or own, enumerable or not, which is what the option readers see; an option set
  to `undefined`, a symbol key and a name `Object.prototype` has (`constructor`, `toString`) are taken
  as absent, so an options object from another realm, such as a `vm` context, is read as before. The check comes before any
  option is read: `fromOptional()` makes it when the value is missing too, and `fromBuffer()` before
  it reads the bytes, which a refusal leaves as given. Options that are not an object (a string, a
  number) are refused with a `TypeError` as well, where they were accepted.
- 8082cf7: The worker handoff rebuilds a sealed value sealed. `toWorkerPayload()` lists the keys of the values
  that were sealed, or built with `fromBuffer()`, in the payload's new `sealed` field, and
  `fromWorkerPayload()` rebuilds each of them with `{ sealed: true }` under the receiving side's own
  key, so once the payload is consumed the worker holds no live string for it. Before, every value
  arrived unsealed, and a value whose protection was that it is held as ciphertext lost it at the
  boundary. **Breaking for a receiver made by `workerFor()` for a class with no sealing storage:** it
  refuses such a payload with `UnshareableConstraintError` (constraint `'sealed'`), before anything
  is rebuilt, and consumes it unless `keepPayload` is set. A `sealed` field that is not a list of
  the payload's keys is refused as malformed. **Breaking across versions:** a payload that lists a
  sealed value is marked `__sensitiveWorkerPayload: 2`, which a receiver of 0.6 refuses as malformed
  rather than ignoring the field and rebuilding the value as a string, so a `fork` whose child runs
  an older install fails closed; a payload with nothing sealed is still marked 1 and crosses as
  before. 0.6 reports it as a payload carrying no marker, and does not consume a payload it refuses,
  so the plaintext stays in `workerData` or the message while that object lives: drop it. This
  version reads both, and refuses a payload marked 2 whose `sealed` list was taken out.
- c1cd07e: **Breaking for untyped code.** `wrapSensitiveByPath()` refuses a key a path's entry does not read
  (`klass`, `label` and `options` are read), and `wrapSensitiveByClassification()` one its options do
  not read (`label` and `options`), with a `TypeError` naming the key and the path, before anything
  is wrapped. `{ klass: 'credential', ttl: 60_000 }`, where `{ klass, options: { ttl } }` was meant,
  or `{ ttl }` handed as the classification options, wrapped every value with no deadline. As for the
  constructor's options, every string key below `Object.prototype` is checked; a key set to
  `undefined` and `constructor` are taken as absent. The same holds for the pair `wrapFor()` makes
  for a class. A classification spec is checked for its own keys (`fields`, `rules`, `fallback`) by
  `wrapSensitiveByClassification()` and `checkClassifiedFieldsWrapped()`, so `{ fallback, options }`
  passed as the spec is refused rather than wrapping with no deadline; a package that compiles a
  spec of its own (secrets, env, sops, typeorm) checks that spec's keys itself, or not at all. A classification rule
  is read for `pattern` and `klass`, and one carrying another key is refused, in every package that
  compiles a spec, since they share the compiler. `validateSensitiveFieldConfig()` throws on the key
  the wrap would refuse, naming itself, rather than reporting the config valid. A missing entry, or
  one that is `null` or another non-object, is refused naming its path; each entry is read once, so
  the entry checked is the entry wrapped. `refuseUnreadKeys(given, known, where)`, the check itself,
  is exported from both roots for code that reads its own options or configs.

### Patch Changes

- 2e35f0f: `SensitiveBsonError` no longer tells the reader to use `@platform-sec/sensitive-string-mongoose`,
  a package that does not exist.
- 22de47f: `equals()` refuses a comparand that is neither a string nor a sensitive value with a `TypeError`, on
  every path and before either value is read. An unsealed `credential` used to compare a `Buffer` by
  its bytes and answer `true` for `Buffer.from(itself)`, an unsealed `sensitive` value answered `false`
  for any comparand of the wrong type, `undefined` included, and a sealed value raised.
- 0a9f2ae: Four more reads take only what the caller set, so a field that a merge of untrusted JSON wrote onto
  `Object.prototype` is read as absent:

  - `createChildContext()` no longer gives the child the inherited `tags` of an ambient context
    that has none. Before, a polluted `tags.sink` or `tags.host` satisfied a value's destination
    binding under any such context.
  - `sensitiveTemplate()` and `templateFor()` no longer reveal interpolations under an inherited
    `ctx` or name the result with an inherited `label`.
  - A classification spec no longer takes an inherited `fields`, `rules` or `fallback`. Before, an
    inherited `fields` entry classed a credential `'plain'`.
  - `deriveKeyedToken()` no longer takes an inherited `length` or `domain`.

- 30a1109: Measured against 0.6.1, one operation per process: constructing a value with no options, `reveal()`,
  `equals()`, `serialize()`, the redaction walkers and `wrapSensitiveByPath()` cost what they did,
  within about 10%, or less. `checkClassifiedFieldsWrapped()` over a payload already wrapped takes
  about a quarter of the time, since it no longer classifies leaves that are not strings. A value
  constructed with `ttl` and `maxReveals` takes about two and a half times as long to build (some
  0.5 us against 0.2 us on the machine measured) and half as long again to reveal, and `serialize()`
  and `deserialize()` of a value with a deadline take two to two and a half times as long, because
  each constraint is now a guard with its own state. A chain of `substring()` calls, `concat()` and
  `deserialize()` take between a quarter and a half longer. `RELEASING.md` has the figures.
- 3220840: A value's policy comes from its binding alone: an own `policy` property written on an instance no
  longer replaces it, which could render a revoked value's plaintext. `reclassify()` refuses a class
  with no registered policy before reading the value, instead of returning one that throws on every
  rendering.
- 0e5ec4c: Source maps carry their TypeScript source inline, so a stack trace or a debugger mapped through
  them shows the code. They used to name `../src` files the package does not ship.
- b95727c: `containsRedactionMarker()` and `redactionMatchers()` recognise what a class bound with policies of
  its own renders, from `createSensitive({ policies })` or `bindSensitive()`, a `markerPattern`
  included. They read the registry only, so a value of such a class turned into its marker
  (`${value}` in a header, a column or an environment variable) passed every guard built on them:
  `sensitive-http` sent `Bearer [api-key]`, and the data-layer and secrets write guards would have
  stored it.
- 539f191: `null` as the options argument is no options again, as in 0.6.1, for the constructor and
  `fromOptional()` of every class. Before this, both handed it to the option readers, which read a
  property of it and threw `TypeError: Cannot read properties of null (reading 'ttl')`, while
  `fromBuffer()` took it. The type never allowed `null`, so this reached untyped callers and code that writes
  `opts ?? null`.
- 1b38b64: `onExpire` is called as a plain function, with `this` undefined. It used to be called as a method of
  the value's expiry state, so a callback written as a method could move the deadline or allow
  renewal, and a later reveal of an expired value returned the plaintext with no `renew()`, no
  policy check and no audit record of a renewal, even for a credential whose policy forbids renewing.
  A callback that read `this` now gets `undefined`.
- 5fb98f7: The redaction walkers no longer let a serialized value or a reveal through four routes that property
  tests found:

  - `redactInStructure()` and `safeStringify()` copied a `toJSON` method into their output when the
    walk had not called it (a getter that answered differently the second time, or a Proxy that
    refused `in`), and `JSON.stringify` then called it outside the redaction scope. A function under
    `toJSON` is never copied now.
  - They copied an Error's `name`, `message` and `stack` without walking them, and returned a Date
    with its own `toJSON`. The three fields are walked, and a Date comes back as a fresh one.
  - `redactCopy()` returned an Error, a RegExp, a Promise or any object with a `pipe()` method by
    reference, and serializers emit their own enumerable properties. A plain object with `pipe()` is
    copied, and a pass-through object whose own properties hold a sensitive value becomes
    `[Unreadable]`.
  - `containsSensitive()` and `sensitiveClassesIn()` read only plain objects, so they answered `false`
    for a value under an Error's own property or a tagged class instance. They read every object's own
    enumerable properties now, except an array's named properties and a typed array's bytes.

  A payload nested deeper than the walks could recurse made `safeStringify()` throw and
  `sensitiveClassesIn()` miss a class. `containsSensitive()` and `sensitiveClassesIn()` no longer
  recurse, and `redactInStructure()` and `redactCopy()` put `'[Too deep]'` in place of anything below
  2000 and 1000 levels.

- 5fb98f7: Stricter wire and bulk-wrapping checks, from property tests:

  - `deserialize()` refuses an unknown field that is non-enumerable or inherited from a class, as it
    refuses an enumerable one. It already honoured a known field found that way.
  - `fromWorkerPayload()` refuses an `audited` flag that is not `true` or `false`, which it used to
    read as "not audited", accepting the payload with no hook.
  - `wrapSensitiveByPath()` follows a key named `constructor`, `prototype` or `__proto__` when it is an
    own data property, as a parsed body's is, instead of leaving the string there unwrapped.
  - `checkSensitiveFieldsWrapped()` reports a path through an array of objects (`cards.pan`), which
    the wrap does not follow, and `validateSensitiveFieldConfig()` reports it as unwrappable rather
    than missing. Both used to pass a payload holding those strings in the clear.
  - Of two declarations that overlap through an array (`keys` and `keys.1`), the deeper wins,
    whatever order the config lists them in. A field declared credential under an array declared
    sensitive used to arrive as sensitive.
  - A classification spec keeps the `fallback` it was compiled with, as it keeps its fields and rules.

- 5868297: A `serialize()` payload met by `safeLog`, `safeStringify`, `redactInStructure` or `redactCopy` is
  rendered `[REDACTED:<class>]` when the registry's policy for its class renders from the value, as
  `deterministicRedaction()` does. Before this the walk rendered it with that policy, so a payload
  from a `createSensitive()` class whose own policy renders a constant got the registry's correlation
  tag: the wire does not record which class serialized it. A `SensitiveString` payload under
  deterministic redaction loses its tag in log output for the same reason. A payload under a constant
  policy renders as before.
- ad4d8ce: The tarballs no longer carry declaration maps (`*.d.ts.map`). They pointed at `src/*.ts` files that
  no tarball ships, so an editor following one found nothing.

  Packages that still set `"module": "./dist/index.js"` no longer do. The build is CommonJS, and a
  bundler that read the field as ESM got CommonJS. Core and zod dropped it earlier.

  Each build now empties `dist` first, so a file from an older build (for example a test fixture
  from before a tsconfig excluded `src/__tests__`) cannot be packed.

- 431f3d6: A field on `Object.prototype` no longer loosens a check. A merge of untrusted JSON that writes
  `{"__proto__": {...}}` puts a field on every object in the process, and checks that read a field
  usually left out took it as stated:

  - `sink`, `host` and `principal` let a reveal through a destination binding when the reveal
    context's `tags` did not state them, and `tags` did when the context had none.
  - `allowMask` and `allowPartialQueries` allowed masking and partial queries for a class whose
    policy did not set them, and `allowRenewal` made a credential renewable, since the built-in
    `credential` policy does not set it either.
  - `sealed: false` turned `sealByDefault` off for a value built with any options object.
  - `region` and `datacenter` satisfied an environment restriction when the environment info stated
    neither, and `setEnvironmentInfo()` took an inherited field as the caller's.
  - `allowUnaudited` let `fromWorkerPayload()` accept an audited payload with no hook, and a
    payload with no `context` (or a context with no `tags`) took the inherited one.
  - In `@platform-sec/sensitive-string-llm`, `advisory` and `allowSendToExternal` let
    `sendToExternal()` send a value whose policy said nothing about external sinks.

  Each is now read as absent when only `Object.prototype` has it. A field from anywhere else in the
  prototype chain still counts, so a policy written as a class with getters reads as before.

  Pollution that adds a constraint still adds it. A value's wire form is decoded with every
  enumerable field counted, inherited ones included, so after such a merge `deserialize()` refuses
  every payload for a field no kind owns, and an inherited `revoked` revokes. A field one of the
  built-in guard kinds reads, already on `Object.prototype` when core loads, stops it from loading.

- dd59297: `registerPolicy()` reads `overwrite` and `skipRedactValidation` as the caller's own fields, and
  `setDevMode()` reads `logReveals` and `showPartialValue` the same way. Each is a permission, and a
  polluted `Object.prototype` (a JSON merge that writes `{"__proto__": {...}}`) used to grant it for
  every call that left it out: a policy whose `redact` echoes the value was accepted, an existing
  policy was replaced without `overwrite`, and development mode logged a prefix of every revealed
  value. A field set on a class prototype below `Object.prototype` still counts.
- 6be32d4: `hash()` and `hmac()` read a sealed value, and a protected HMAC key, as bytes they zero, instead
  of as a string. The string read left a plaintext copy of a sealed value in process memory on every
  digest, and its cost depended on the characters the value held: at 1024 bytes of two-byte UTF-8
  characters, `hmac()` took about 6us more than for ASCII, out of about 20us. Digests are unchanged.
  A string read of a sealed value (`reveal()` and the operations that need text) now also zeroes the
  buffer it decoded from, which was left in freed memory beside the string.
- 4327c52: `wrapSensitiveByPath()` and `unwrapSensitiveByPath()` refuse a list of paths given in place of the
  config object with a `TypeError`. `['auth.token']` has the keys `'0'`, so the walk found no path
  and returned every field as the plain string it was, with nothing to say a field had been left
  unprotected. TypeScript rejects the list; untyped code did not.
