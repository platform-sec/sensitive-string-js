# @platform-sec/sensitive-string-scrub

## 0.3.0

### Minor Changes

- 2483778: Imports the names core's root no longer exports from the core subpaths that hold them, each package
  from the ones it uses (`/redact`, `/wrap`, `/classification`, `/template`, `/redaction-marker` or
  `/reference`). Needs core 0.8.0.

### Patch Changes

- add9d92: `findCoreImports()` sees an import from a core subpath, and also a default import, a namespace
  import, `export *`, a side-effect import, `require()`, `import x = require()`, a dynamic `import()`
  and `createRequire(f)(...)`, each of which it reports as the name `*` so that no allowlist passes
  one. An `export { name } from` core is reported by name. It reads a statement written without
  spaces, and a clause with a comment inside its braces. It reports an import from lite as one from
  core, since lite's subpaths carry the same names.
- Updated dependencies [5008279]
  - @platform-sec/sensitive-string-core@0.8.0

## 0.2.1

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

- 6c7b52c: Each package's range on another package of this repository starts at that package's current
  version. A package released after a core patch that added a name it imports therefore requires
  that patch. Before, the range kept its old floor until a release fell outside it, so the package
  could be installed beside a core that lacked the name.
- b501764: The scrubbing, APM, LLM and metrics integrations read their options through `ownOptions()`, so an
  option the caller left out stays absent after a merge of untrusted JSON has written
  `{"__proto__": {...}}` somewhere in the process. Before, the option was read from
  `Object.prototype`:

  - an inherited `onMatch: 'observe'` or `allowKeys` let an `authorization` header through every
    error reporter;
  - an inherited `onError` that Bugsnag rejected dropped the scrubber along with the caller's
    callbacks;
  - an inherited `captureHeaders` or tracer `_config` made dd-trace capture headers nobody named;
  - an inherited `sink`, `reason` or `tags.host` satisfied `sendToExternal()`'s required checks;
  - an inherited `key` minted an LLM entity handle under a key the attacker knows;
  - an inherited `port` or `trackReveals` redirected or silenced the metrics.

  The Datadog integration reads the tracer's private state one field at a time, so none of the
  tracer's getters run. `meteredContext()` now reads `auditReveal` once, when the context is built.

- ad4d8ce: The tarballs no longer carry declaration maps (`*.d.ts.map`). They pointed at `src/*.ts` files that
  no tarball ships, so an editor following one found nothing.

  Packages that still set `"module": "./dist/index.js"` no longer do. The build is CommonJS, and a
  bundler that read the field as ESM got CommonJS. Core and zod dropped it earlier.

  Each build now empties `dist` first, so a file from an older build (for example a test fixture
  from before a tsconfig excluded `src/__tests__`) cannot be packed.

- 7a1d47f: `expectNoCanary()` from `/testing` no longer prints the canary in its failure message. Before, it
  replaced only the first copy in the window around a sighting, so a second copy close by was
  printed whole, or cut in half at the window's edge. An encoded copy beside the raw one (base64,
  base64url, hex, percent encoding) was printed too, and a Map key holding the canary appeared in
  the path. The window and the path now replace each of those forms.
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

- f67efd7: Add `onMatch: 'censor' | 'observe'` to the scrub policy. Default `'censor'`, which is what every
  payload got before.

  ```ts
  const policy = resolveScrubPolicy({
    onMatch: 'observe',
    onScrub: (report) => counts.record(report.kind, report.deniedKeys, report.deniedValues),
  });
  ```

  Under `'observe'` a denylist match is left in place and still reported, so a payload reaches the
  vendor as it did before this package was installed and the report says what would have been
  censored. The report is the same one `'censor'` produces for the same payload, asserted across every
  position in the canary sweep, and it still carries no value. This is the measurement mode for the
  weeks before a denylist is trusted: an operator reads the denied key names and matched shapes off
  the reports, adds the `allowKeys` entries their application needs, and flips the switch with a
  number in hand rather than a hope. It is not an operating mode, and the README says so in the first
  sentence.

  It governs stage 2 only. A `SensitiveString` and a `serialize()` result are replaced under either
  setting, because that stage touches nothing the application did not classify itself, and a wrapped
  value renders its marker under every vendor's serializer regardless. Under `'observe'` the failure
  path hands the vendor the payload it was given rather than a stub, since a mode whose promise is to
  change nothing cannot replace an event; the report still says `failed`, which is where the operator
  learns that the walk broke on a shape before `'censor'` would have broken it in the open. A misspelt
  mode censors, so the option fails closed. `mergeScrubPolicy` carries it with the caller winning over
  the vendor package, like the other single-valued fields, and every vendor package accepts it through
  its existing policy argument.

- 48f6213: Opt-in value shape recognizers, and two exports the vendor packages needed.

  `denyValues` takes pattern names or your own `RegExp` and is empty by default, which is the whole of
  this layer's answer to whether a denylist should ever match on value shape. Everything else here
  matches on key names and paths, because a scrubber that decides by looking at a string is a
  classifier and is wrong some of the time, and the thing a user does about an error tracker that hides
  values they needed is turn the scrubbing off entirely. A bearer token forwarded into a field nobody
  named `authorization` is invisible to a key list, though, so the shapes ship: `jwt`, `bearer`,
  `basicAuth`, `pemPrivateKey`, `awsAccessKeyId`, `githubToken`, `slackToken` and `openaiKey`.

  Three rules every shipped pattern follows, each with a test over every pattern rather than an
  argument. Anchored at both ends, including against a trailing newline, since JavaScript's `$` also
  matches before a final line terminator. Linear time, checked against a pathological subject. And a
  prefix a vendor issues rather than a shape that merely looks random. A caller's own `RegExp` is taken
  as written with `g` and `y` stripped, because a sticky pattern carries `lastIndex` between payloads
  and would match on one event and not the next.

  `ScrubReport` gains `deniedValues`, which names the shapes that matched and never the values or the
  paths they matched at: a path is a key name your application chose and is safe on its own, but a path
  paired with a shape name is a map of where to look.

  Also exported: `mergeReports`, which folds a second pass's findings into the report a seam will
  publish while leaving the marker count alone, and `reportScrub`, so a vendor whose callback contract
  is mutate-in-place runs its own guard and still swallows a throwing `onScrub` the same way.

### Patch Changes

- aa609af: `deterministicRedaction()`: a redacted rendering that tells two values apart.

  ROADMAP 6.1. Three log lines saying `[REDACTED:sensitive]` may be one subject or three, and the
  difference is usually the question being asked. Registering this policy replaces the constant with
  `[REDACTED:sensitive:5f2a91c0b74e]`, a stable tag derived from the value, so the lines that share a
  subject look like they do. It is opt-in through `registerPolicy` and changes nothing for anyone who
  does not register it.

  It changes what redacted output means, which is why it is a decision with a threat model behind it
  rather than a formatting option. Redacted output has until now carried no information at all;
  under this policy it carries a keyed fingerprint. Anyone holding the key and a guess can confirm the
  guess against a log line, and anyone holding neither still learns which lines concern the same
  subject, which is the feature and is still disclosure.

  The tag is an HMAC over `deriveKeyedToken`, and there is no unkeyed mode. That primitive was built
  for this feature and for the LLM package's entity handles, and its rules apply here unchanged: a
  16-byte key floor and a 12-hex-character tag floor. Both override the design sketch, which
  defaulted to a plain SHA-256 with an optional HMAC and an eight-character tag. An email address
  under an unkeyed digest is a wordlist lookup, and a redacted log is exactly where an offline attack
  happens, so the factory refuses without a key instead of defaulting to the dangerous version. The
  sketch's `deterministicRedactors` presets are gone with it, since all three were unkeyed. Eight
  characters is 32 bits, where a one-in-a-thousand collision arrives at about 3,000 distinct values,
  and a collision merges two subjects into one in a log, where it reads as a fact.

  `salt` became `scope`: a domain component mixed in ahead of the value on top of a mandatory key,
  rather than the sketch's alternative to one. It keeps the use case the sketch wanted it for,
  bounding correlation to a session or a tenant, and drops the reading that a salt is a substitute
  for a key, which it is not, because it sits in the same row as the digest.

  `credential` is refused. A password or an API key is guessable by construction, so a stable tag
  turns every log line into an oracle for confirming a guess against, for anyone who later obtains
  the key. The sketch's own "When NOT to Use" section says so; this makes it the behaviour. The
  refusal is hard-coded rather than read from an advisory flag, because every existing flag answers a
  different question, and it is escapable through `createDeterministicRedactor`, the bare
  `(value) => string` primitive, which is one line that shows up in review.

  `deterministicRedaction` starts from the class policy currently registered and replaces only
  `redact`, so `requireConstantTimeEquals`, `allowMask`, `checkRevealAllowed`, the advisory flags and
  every deadline rule survive a registration that would otherwise drop whichever one a hand-written
  policy forgot to name. It also mixes the class into the derivation, the way `entityHandle` does, so
  one string classified two ways gets two tags.

  One registration covers `toString()`, `toJSON()`, `inspect()`, `redactInStructure`, `redactCopy`,
  `safeStringify`, a `mask()` that could not meet its floor, and a `serialize()` payload caught by a
  redaction walk, which renders the same tag as the instance it came from. `expectRedacted` in
  `sensitive-testing` needed no change, because it has always read the expected rendering off the
  instance rather than assuming `[REDACTED:class]`; that claim is now covered by a test rather than
  by a comment.

  That reach is worth naming twice over. It includes output bound for somewhere else: the
  error tracking and APM integrations scrub through `redactCopy`, so an instance in a Sentry event, a
  Bugsnag report, a Rollbar item or a Datadog span carries the tag. And the guards that refuse to send
  a redaction onward learn a policy's marker by redacting two probes and keeping the answer when both
  agree, which a value-dependent policy defeats by construction, so `SensitivityPolicy` gains an
  optional `markerPattern` and this policy declares one. Without it a custom `prefix` would have
  silently blinded `assertNoMarker` in the HTTP clients. The marker recognizers in `llm` and `scrub`
  had a 64-character inner bound that the longest tag overran, and now allow 96.

  The key is not the only way to confirm a guess, which the design's threat model did not say. Anyone
  who can get a value of their own choosing redacted into output they can read has an oracle: submit a
  guess, read its tag, compare it with a tag from the log. HMAC-SHA256 is a PRF, so this does not
  recover the key; it does reduce "an attacker who holds the key" to "an attacker who can reach the
  service".

  Where redaction runs has two consequences, both deliberate and both worth knowing. It is not a
  reveal, so it fires no audit hook, charges no reveal budget, and keeps working on an expired or
  revoked value: a dead value still emits its tag, which is the same disclosure the live one made and
  no new one. And it runs on every rendering with no cache, because a cache keyed by value is a table
  of plaintexts with the lifetime of the process. Measured on Node 22.15.0, a redaction costs about
  20 ns under the constant policy and about 2.6 µs under this one, so the sketch's "negligible
  overhead" holds for a log line and not for a hot loop.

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
