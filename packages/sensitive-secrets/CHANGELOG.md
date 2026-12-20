# @platform-sec/sensitive-string-secrets

## 0.4.0

### Minor Changes

- 2483778: Imports the names core's root no longer exports from the core subpaths that hold them, each package
  from the ones it uses (`/redact`, `/wrap`, `/classification`, `/template`, `/redaction-marker` or
  `/reference`). Needs core 0.8.0.

### Patch Changes

- Updated dependencies [5008279]
  - @platform-sec/sensitive-string-core@0.8.0

## 0.3.0

### Minor Changes

- e534f2e: The secret sources read the provider response fields that choose or loosen what they return as
  absent when only `Object.prototype` has them. These are fields that are legitimately missing at
  times. Before, a merge of untrusted JSON that wrote `{"__proto__": {...}}` anywhere in the process
  supplied the missing field for every response:

  - an AWS secret stored as binary was returned as a polluted `SecretString`, wrapped as the
    credential;
  - an empty Kubernetes Secret gained a polluted `data` map;
  - Vault, Infisical, GCP, OCI and Key Vault took a polluted value or secret map when the response
    had none;
  - a polluted `renewable` or `lease_duration` loosened a Vault lease, and a polluted
    `nanos` or `seconds` moved a GCP deadline later.

  `responseField(target, key)` is exported from sensitive-secrets for a custom source to read its
  responses the same way. A field on a class prototype below `Object.prototype` still counts, so a
  protobuf message or SDK model reads as before. An OCI response with no secret bundle, and a Vault
  response whose `wrap_info` is `null`, now throw `SecretPayloadError` instead of a `TypeError`.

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

- 98b9030: The secret sources read their options, references and classification specs through `ownOptions()`,
  so an option the caller left out stays absent after a merge of untrusted JSON has written
  `{"__proto__": {...}}` somewhere in the process. Before, the option was read from
  `Object.prototype`:

  - an inherited `endpoint` sent the source's token to another host (Doppler, Infisical, Vault);
  - an inherited `binary` or `env.PATH` ran another program with `SOPS_AGE_KEY` set;
  - an inherited `fallback`, `fields` or `rules` left a secret field plain;
  - an inherited `allowRenewal`, `staleOnError` or `lifetime` kept a secret past its expiry;
  - an inherited `version`, `namespace`, `project` or `vaultId` read a different secret.

  `normalizeRef()` now returns a null-prototype object, so a custom provider that calls
  `ref.hasOwnProperty()` on it should use `Object.hasOwn()`. An unknown Kubernetes secret type now
  throws a `TypeError` naming the type.

  Responses from a provider's SDK or API are still read as they arrive.

- b036749: Two copies of secret material that outlived a load are gone, and the sweep sees where SDKs keep a
  response.

  - `decodeBase64` and `decodeBase64Map` validated the encoded secret with a regular expression, and a
    successful match leaves its subject in V8's legacy statics: after a Kubernetes Secret load,
    `RegExp.input` (also `RegExp.$_` and `RegExp.leftContext`) held the base64 of the last value
    decoded, readable by any code in the process until the next successful match anywhere. The
    validation is now a loop and accepts exactly what the pattern accepted.
  - The cache kept every unwrapped leaf of a bulk load for its TTL, including the ones no call can
    return. `materialize` leaves an array or a number unwrapped whatever its class, so
    `{ "backup_codes": ["..."] }` read with `getAll(ref, { fallback: 'credential' })` stayed in the
    cache as plaintext for a minute after a read that never handed it out. A cache entry now keeps an
    unwrapped leaf only if it is a string or a field `getJson` declared, which is everything either
    call returns.
  - `assertNoCanaryInError`, and so `sweep`, now also walk an error's own properties, non-enumerable
    and symbol-keyed ones included, through the new `errorPropertyText` in `/testing`. AWS, Azure,
    `@kubernetes/client-node` and google-gax all keep a response body on an error where
    `JSON.stringify` and the message do not reach.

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

## 0.2.0

### Minor Changes

- 29c6f87: Add transmission references: send a pointer to a secret instead of the secret.

  ROADMAP 6.5, release one of two. `serialize()` puts the raw value on the wire and asks the transport
  for confidentiality, which is a fair deal for mTLS between two services in one trust domain and a
  poor one everywhere the payload comes to rest. A job in SQS, Kafka, a `jobs` table or a webhook
  retry buffer sits there in plaintext for as long as the retention allows, and a transport that
  terminates at a mesh sidecar, an API gateway or a logging proxy is decrypted somewhere in the
  middle. Where the value came from a store both sides can reach, `toReference(record, { store })`
  sends where it is and the receiver fetches it with its own credentials, so the value never leaves
  the process that read it.

  There is no `token.toReference()`, and the reason is not ergonomic. `#derived` unions the state of
  every source instance into the derivative, which is right for constraints and inverts what
  provenance means: a `toReference()` on the instance would let `token.substring(0, 4)` mint a pointer
  to the whole credential, and the receiver would have no way to tell the difference. The label rule
  is the second reason, since it strips everything identifying the account, project, tenancy or host,
  so an instance knows a path and not which of an organization's stores that path is in, and the same
  logical path usually exists in staging and in production. Minting takes the `ref` a read returned,
  which contains no secret material by construction, and `store` is required rather than derived from
  the source, because inventing one from the endpoint would put an internal hostname into a payload.

  Minting is not a reveal. It performs no I/O and never touches `#value`, and recording it as one
  would make a sink that counts reveals to decide whether a credential is over-used count every
  message that merely mentions the secret. That is the call `SecretLoadEvent` already made for loads,
  for the same reason.

  Resolving is the half with the security content, and it is not `get()` under another name.
  `createReferenceResolver({ store, source, allow }).resolve(ref, { context })` runs in the receiver,
  with the receiver's credentials, against a path a sender chose, which is the shape of every confused
  deputy: unconstrained, it lets anything that can enqueue a job read any secret the receiver's role
  can read, using the receiver as the oracle. So the allowlist is required, there is no permissive
  default, and the empty list is legal and resolves nothing. The checks run in order and each precedes
  the fetch: the caller's own context, then the shape and the format version, the store identity
  compared exactly, a path carrying a traversal, an empty segment, a leading slash or a control
  character, a version outside `[A-Za-z0-9._:-]{1,128}`, an entry covering the path, and an entry that
  resolves this kind of reference and declares this field. Then the class, as the strictest among the
  covering entries and then the more restrictive of that and the reference's: a class on the wire may tighten what the receiver does and may never loosen it, because
  a receiver that took `klass` from a payload would let a sender turn off constant-time comparison for
  a credential, lift the refusal on partial queries, and let `mask()` disclose a prefix.

  A path is refused rather than normalized. Normalizing would mean this library and the provider each
  holding an opinion about what `kv/a/../b` means, and a disagreement between two normalizers is how a
  path that fails the allowlist reaches the store anyway. It is also refused for carrying `%`, `\`,
  `?` or `#`, which is a stronger rule than "no `..` segment" and a measured one rather than a
  cautious one: a provider builds its request as `new URL(base + path)`, which is what
  `sensitive-vault` does, and on Node 22.15.0 the WHATWG parser applies its double-dot rule to the
  percent-decoded segment and reads a backslash as a separator, so both
  `kv/payments/%2e%2e/%2e%2e/auth/token/lookup-self` and `kv/payments/..\..\auth/token/lookup-self`
  leave an allowlisted subtree while passing a check over `/`-split segments, and the second carries
  no percent sign at all. A `?` turns a read of a permitted secret into a different request against
  the same store. The suite pins that parser behaviour next to the refusals, so the rule keeps its
  reason attached. A version is checked against a charset rather than escaped, for the same reason.
  Patterns are a trailing `*` on a segment boundary and nothing else, with no regex, and a malformed
  one throws at construction rather than silently matching nothing.

  Where entries overlap, the class is the strictest among them rather than the first one's. A subtree
  rule and a rule for one path under it are how an operator writes an allowlist, and taking the first
  would make `[{ path: 'kv/*', klass: 'sensitive' }, { path: 'kv/payments/stripe', klass:
'credential' }]` resolve the Stripe key as `sensitive`, which is a security control whose answer
  depends on the order two lines were written in. The allowlist is copied entry by entry and frozen at
  construction for the same kind of reason, so a caller holding the array or an entry cannot widen a
  live resolver afterwards.

  A refusal is a `ReferenceRefusedError` carrying `reason`, and the path is on `error.path` and never
  in `error.message`: a refusal is the case where the sender is least likely to be one this receiver
  trusts, and interpolating what they sent would put attacker-chosen text into the receiver's own
  logs. As everywhere in this package, no error sets `cause`.

  `core` gains the format and nothing else: `SensitiveValueReference`, `isSensitiveValueReference()`,
  `carriesReferenceMarker()` and `referenceFormatVersion()`. It has no minting and no resolving,
  because both need the store, the version and the credentials, and it would have had to model stores
  and accounts to hold them. What the format is doing in `core` is that the walks which must decide
  what to do with a wire object are there, and what they decide for this one is to leave it alone: a
  reference carries no secret material, resolving it needs credentials of the reader's own, and
  redacting it would make a reference-passing system undebuggable for exactly no gain. Those
  assertions are positive in the suite rather than absent from it, so a later change to redact
  everything with a `__sensitive`-shaped marker fails a test instead of shipping.

  Two smaller decisions worth recording. `resolve()` requires its own `RevealContext`, for the reason
  `PutOptions.context` does on the write path, and checks for it before it looks at the reference at
  all, because a receiver that forgot its context has a mistake of its own and reporting that as a
  fault in what arrived would point whoever reads the log at the wrong party. That context is
  installed as a child of the ambient one, so an application's `auditReveal` is inherited rather than
  dropped and a provider that reveals its own token to authenticate the request records that reveal
  under the caller's name. And `pinVersion`
  defaults to true, since a reference stands in for a value and a value does not change between the
  send and the receive, with the cost stated where the option is: a pinned reference outlives the
  rotation that was meant to retire the old version, and queue retention shorter than the rotation
  interval is the honest fix. The `'unknown'` a provider reports when it has no version is a sentinel
  rather than a version, and is never pinned.

  The encrypted envelope, the other half of 6.5, is a separate release and is not in this one.

### Patch Changes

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
