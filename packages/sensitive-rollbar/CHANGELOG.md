# @platform-sec/sensitive-string-rollbar

## 0.2.2

### Patch Changes

- Updated dependencies [5008279]
- Updated dependencies [2483778]
- Updated dependencies [add9d92]
  - @platform-sec/sensitive-string-core@0.8.0
  - @platform-sec/sensitive-string-scrub@0.3.0

## 0.2.1

### Patch Changes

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

- 9b019f2: The `payload` option given to `withSensitiveScrubbing()` is scrubbed before Rollbar sees it.
  Rollbar copies the constructor's options into `notifier.configured_options` after every
  transform, so `payload: { custom: { password } }` was censored in `custom` and sent verbatim in
  that copy, on every occurrence. If the option cannot be scrubbed, construction throws
  `RollbarScrubbingError`.

  A wrapped value passed as the custom argument (`rollbar.error(err, value)`) no longer leaves its
  label at the payload root. Rollbar copies the custom data's keys onto the root, so the label
  arrived as `data.label`, where `reportLabels: false` did not reach it.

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

- 38387f6: A Rollbar integration, over the shared `@platform-sec/sensitive-string-scrub` layer. Everything
  below was measured on Node 22.15.0 against `rollbar` 3.1.0, driving the real SDK to a server on
  loopback and asserting on the bytes that left the process, with a companion case requiring each
  position to leak once the scrubbing is removed.

  `rollbar` is thin, and its README says so rather than manufacturing value. The vendor already ships
  the best defaults measured and applies them before the one seam a user can install. Two findings are
  what the package is actually for. Rollbar is the only SDK measured that does not honour `toJSON()`: a
  wrapped value arrives at every seam as `{ klass, label }`, so its value is safe because the private
  field is unreachable, and its **label was being transmitted** on every payload. The package
  recognizes that shape, puts the marker back, and routes the label into the report where
  `reportLabels` governs it. And a `transform` that throws makes Rollbar set `options.transform = null`
  and send the original untransformed item, so one exception disables scrubbing for the life of the
  process; a caller's own `transform` is therefore called inside the guard rather than beside it.

  A `transform` you supply runs _before_ the scrubber and is called inside the guard, so a bug in
  your callback cannot disable this package.

  The seam inventory is checked against the shipped `index.d.ts` rather than at the type level,
  because `keyof Rollbar.Configuration` widens to `string` in this program and a type-level check
  against it would pass vacuously.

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
- Updated dependencies [f67efd7]
- Updated dependencies [48f6213]
- Updated dependencies [29c6f87]
  - @platform-sec/sensitive-string-core@0.6.0
  - @platform-sec/sensitive-string-scrub@0.2.0
