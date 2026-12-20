# @platform-sec/sensitive-string-newrelic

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
- c9b12c9: The README lists what the leak matrix found outside the attribute settings: a raw value in a
  custom event's attributes, in a log event, in `labels`, and in the agent's log at trace level
  is sent as it is. An outbound call's query string is captured at stock settings and is removed
  by the `request.parameters.*` exclude this package already generates.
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

- 825ae8e: A New Relic integration, over the shared `@platform-sec/sensitive-string-scrub` layer. Everything
  below was measured on Node 22.15.0 against `newrelic` 14.3.10, driving the real agent in its
  serverless mode and decoding the gzipped payload it would otherwise post to the collector, plus
  direct calls into the shipped `AttributeFilter`, with a companion case requiring each position to
  leak once the configuration is removed.

  Like the Datadog half of this row, it does not close a default leak. At stock defaults the agent
  collects exactly six headers off a hard-coded list, none of them a credential, writes query
  parameters at destination `NONE`, and never reads the body. `allow_all_headers: true` is the opt-in
  that leaks, and it puts `authorization`, `cookie` and `request.headers.xApiKey` into the payload.

  There is nothing to wrap: the agent's 39 public API methods include no payload callback. So
  `sensitiveAgentConfig` is a pure function returning a configuration fragment, and two measured facts
  shape what it generates.

  Names are translated. The agent maps 50 known headers to camelCase and puts the rest through a
  fallback that title-cases every segment after the first, so an exclusion written as
  `request.headers.x-api-key` is silently ignored where `request.headers.xApiKey` is honoured. The map
  and the fallback are reproduced rather than imported, and a test pins the reproduction against the
  shipped agent on all 50 names plus a fixture set of shapes outside it. Because the fallback is not
  injective over casing, the generator emits every spelling it can derive rather than guessing which
  one will arrive.

  Rules are exact, and emitted in every casing. The agent compiles them into a `RegExp` with no `i`
  flag while `resolveScrubPolicy` lowercases, so generating from the resolved denylist alone excluded
  `accesstoken` and transmitted `accessToken`, and did the same for `refreshToken`, `sessionId`,
  `clientSecret`, `privateKey`, `confirmPassword`, `passwordConfirmation`, `secretKey`, `secretToken`
  and `idToken`. Each of those is in the shared list in that casing precisely because that is how it
  appears in a JavaScript payload, so the generator reads the source lists as written and emits both
  spellings. `filter.test.ts` pins all ten through the agent's own `AttributeFilter`.

  Rules are exact, not wildcards. The agent resolves include against exclude by match strength, so a
  wildcard exclusion is a default that any more specific include lifts, global or per destination,
  while an exact global exclusion is a floor nothing in the configuration surface can raise. A
  generator that emitted `request.headers.*` and called it done would produce a configuration that one
  later `include` line silently reopens. The one wildcard the package can emit is opt-in and documented
  as beatable, with the measured table in the README.

  `sensitiveAttributes` is the small opt-in beside it. The agent accepts only `string`, `number` and
  `boolean` and drops everything else with a debug log, so a wrapped value added as a custom attribute
  arrives as nothing rather than as its marker, and the obvious fix a hurried engineer reaches for is
  `reveal()`. It runs the shared walk and coerces what is left, so the marker arrives instead.

  The README states what no part of this package can reach, and names log forwarding first:
  `application_logging.enabled` and its `forwarding.enabled` both default to true, which is the one
  default-on egress in either agent of this row, and by the time a log record exists a revealed value
  is an ordinary string.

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
