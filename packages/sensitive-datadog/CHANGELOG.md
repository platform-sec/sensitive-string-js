# @platform-sec/sensitive-string-datadog

## 0.2.3

### Patch Changes

- Updated dependencies [5008279]
- Updated dependencies [2483778]
- Updated dependencies [add9d92]
  - @platform-sec/sensitive-string-core@0.8.0
  - @platform-sec/sensitive-string-scrub@0.3.0

## 0.2.2

### Patch Changes

- 05c9b01: The tag rules now apply to span events, span links and trace tags as well as to the span's
  tags. On dd-trace 6.24.0, a raw value under a denied key in `span.addEvent()`,
  `recordException()` or `addLink()` attributes, or in inbound baggage copied to the trace by
  `baggageTagKeys`, reached the agent intact while the same key on a tag was censored. These are
  read through dd-trace's internal fields, as `getTags()` is, and every read is guarded.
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

- 1294bbf: Re-take the reproduced query obfuscator from `dd-trace` 6.24.0, because the 6.14.0 copy put a fixed
  ReDoS back into a patched agent.

  `composeQueryObfuscation()` installs `DD_QUERY_OBFUSCATION_DEFAULT` in place of the agent's own
  default. The copy was the 6.14.0 pattern, which GHSA-x94g-w73q-hpcw fixed in 6.20.1: its JWT
  branch could start at every `eyJ` in a run of them, so the work grew with the square of the query's
  length (40 KB took 1.1 s). On 6.20.1 or later the package replaced the fixed default with the
  vulnerable one. The new copy is linear on the same input and also carries the agent's widenings:
  `old`/`new` password prefixes, `-` as a separator, `app_key` and `application_key`, JWTs that do
  not start mid-word, and `ssh-dss` and `ecdsa` keys.

## 0.2.0

### Minor Changes

- 825ae8e: A Datadog APM integration, over the shared `@platform-sec/sensitive-string-scrub` layer. Everything
  below was measured on Node 22.15.0 against `dd-trace` 6.14.0, driving the real agent in its own
  process, posting to a local HTTP server standing in for the trace agent, and decoding the msgpack,
  with a companion case requiring each position to leak once the scrubbing is removed.

  This row does not close a default leak, and the README says so first. Measured at stock defaults, an
  inbound `POST /pay?token=<canary>&page=2` carrying `authorization`, `cookie`, `x-api-key` and a JSON
  body with a `password` field produced a server span of exactly three tags: `http.url` with the query
  obfuscated in place, `http.method` and `http.status_code`. No header, no body, no canary. What this
  package closes is the opt-in: `headerTags` puts `authorization` and `cookie` into the payload
  verbatim, and onto the client span as well as the server one, so turning header capture on to debug
  inbound traffic starts transmitting the auth header of every outbound call.

  `installSensitiveScrubbing` composes `hooks.request` on twelve plugins and generates two lists a hook
  cannot reach. The plugin list is the correction the design did not have: `dd-trace`'s `web.js` calls
  `setFramework`, which replaces a request's whole plugin config with the framework plugin's, hooks and
  header list included, so an express-served request runs the **express** plugin's hook and covering
  `http` alone leaves `express.request` carrying the raw header. `express`, `fastify`, `koa`,
  `connect`, `hapi`, `hono`, `restify`, `microgateway-core` and `fetch` all inherit the hook at the
  type level and all needed covering. A seam test reads the shipped `index.d.ts`, resolves the
  interface inheritance, and fails naming any plugin that offers a `hooks` option this package has no
  opinion about.

  The structural walk is load-bearing here rather than defence in depth, for a reason no other vendor
  in this row shares: nothing on the span tag path calls `toJSON()`. `addMixedTag` flattens an object
  one level with `Object.entries`, which is exactly enough to reach the `value` key of a `serialize()`
  result and put a full credential on a tag. The same flattening turns a plain `SensitiveString` into
  `probe.klass` and `probe.label`, so the redaction marker never appears and a label is transmitted
  with no option involved. Both are replaced before the agent sees them, on plugin spans and on spans
  the application creates itself.

  Two behaviours the package composes with rather than replaces. Its query obfuscator is the agent's
  own default pattern, reproduced byte for byte and pinned against the shipped configuration data, with
  one anchored branch appended per denied key the default does not already match. Its header capture
  list keeps a denied header rather than dropping it, so the tag exists and its presence stays
  diagnostic while the hook replaces the value.

  `scrubManualSpans` is on by default and wraps `startSpan`, which measured is what **every** span goes
  through, `dns.lookup` and `tcp.connect` included. So the finish-time walk sees every span the process
  creates after installation, and the hooks stay the primary mechanism because they are the only route
  to the header capture list and the query obfuscator, and because they mark the span so one span
  produces one report. A throw at that seam is contained rather than propagated: a hook body is called
  by the agent, which answers a throw by dropping one span, while `finish()` is called by the
  application, so the last-resort rethrow is caught there, the span is emptied through `setTag`
  instead, and it is finished either way.

  The failure output is a censored tag bag, never `null`, and that is forced rather than chosen:
  `web.js` discards a hook's return value, so `null` would mean the span ships with its original tags.
  It writes `[SCRUB_FAILED]` rather than the ordinary censor, so a reader can tell a denylist hit from
  a broken scrubber. If censoring itself fails the hook rethrows, and the agent's answer to that,
  measured, is to drop that one span while the request succeeds and a neighbouring plugin's span
  survives.

  One thing in the package is not a redaction feature and the README says so. Requiring `http` before
  `tracer.init()` and never requiring it again leaves an application with no HTTP instrumentation at
  all, silently, and the repair is a single `require` after `init()` because the agent patches the
  module object in place. `installSensitiveScrubbing` does that for five core modules, which costs
  nothing and fixes the most common way a `dd-trace` deployment is quietly broken.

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
