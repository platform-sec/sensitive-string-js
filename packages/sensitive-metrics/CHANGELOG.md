# @platform-sec/sensitive-string-metrics

## 0.2.2

### Patch Changes

- Updated dependencies [5008279]
  - @platform-sec/sensitive-string-core@0.8.0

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

- 59ace7a: Count what the library prevented, and price the rest against the emission points that exist.

  `@platform-sec/sensitive-string-metrics` is the collector the redaction observer was built for. It
  subscribes to `observeRedactions()` and publishes
  `sensitive_redactions_total{class, label, surface}` first in its catalog, because every rendering of
  a marker is a place a plain string would have been written, and that is the number a deployment is
  judged on. Installing the package, calling `start()` and mounting a Prometheus endpoint is the whole
  of a measurement-first deployment: no call site changes, and the counter is complete from `start()`
  onward.

  The rest of the catalog is smaller than the design asked for, and each omission has the same reason.
  Core has three emission points, and only three. `observeRedactions()`, process-wide. The
  `auditReveal` hook, which fires for the eight operations in `RevealDetails` and only under a context
  carrying it. And the memory hygiene `WeakRef` count. A refusal fires nothing at all, deliberately:
  the gate throws before the policy hook and before the audit hook so that a denied read is not logged
  as a reveal. Construction and `equals()` fire nothing either.

  So three counters ship rather than six. `sensitive_reveals_total{class, label, operation, context}`
  carries the operation as a dimension, since one hook reports all eight, which makes the design's
  separate revocations counter a dimension value and makes the expirations counter impossible: a value
  does not expire, a read finds it expired and throws. `sensitive_refusals_total{class, code}` is fed
  by the caller through `recordRefusal(error)` or the `meterRefusals` tee, and the README says so
  rather than implying a coverage it does not have. The three histograms are not built, because each
  needs a bracket around an operation and the one hook available fires at a single instant inside the
  gate, so timing from it would measure the hook's own dispatch.

  The three counters have three different coverages, which is the fact most likely to be misread, so
  the README leads with the table and the instruction not to divide one into another. A
  reveals-per-redaction ratio measures how much of your code you wired up, not how your system behaves.

  `withMeteredReveals` exists because the obvious wiring is wrong. Installing a context with
  `auditReveal: metrics.auditReveal` replaces the ambient context wholesale and silently drops whatever
  audit sink the application put higher up the stack, which is a bad trade for a counter. It builds
  through `createChildContext`, inherits the ambient tags, and chains the hooks, calling each through
  the object it was declared on rather than extracting it, since `auditReveal` is a method in
  `RevealContext` and core invokes it as one. The counter runs last, so a reveal an audit sink refused
  is not counted as one that happened.

  Two dimensions carry text the library does not choose, and both are treated as such. The `context`
  dimension is **off by default**: a context name is free-form text from a call site where a request id
  is also at hand, and a metrics store keeps it for months. There is no `context.tags.*` dimension.
  `maxSeries` folds the caller-supplied dimensions into `__other__` rather than dropping events, so the
  total stays right and only the breakdown is lost, and a hard ceiling underneath makes the bound hold
  even where the non-folding dimensions are fed by hand.

  Both exposition formats are line-oriented and one of the label values is caller text, so the escaping
  is the point rather than a detail. A label of `k",surface="x"} 99\nintruder_total{a="b` closes the
  brace, ends the line, and writes a metric of its own into a scrape; the StatsD equivalent is a
  newline followed by `intruder:99|c|#x:y`. Each suite drives the injection its own format is
  vulnerable to and asserts that the result is not a line, and the StatsD suite asserts on bytes that
  crossed a real loopback socket rather than on a string an internal method returned.

  Five defects found while building, and every one is the same mistake: a label value is caller text,
  and the code treated it as a well-behaved identifier. A breakdown accumulated on an ordinary object
  read `toString` off the prototype and rendered `"function toString() { [native code] }1"` as a metric
  value, and would have rewritten the object's prototype for a label of `__proto__`. `StatsDExporter`
  closed its socket in the same turn as its final flush, discarding the datagrams on exactly the
  `SIGTERM` path that flush exists for. `PrometheusExporter` reserved five of its six dimension names
  against `defaultLabels` and missed `context`, and a series carrying one label name twice is a scrape
  Prometheus rejects outright, so a single misconfigured default label would take the whole `/metrics`
  endpoint down. `StatsDExporter` also computed a delta per collector series, but sanitizing a tag is
  many-to-one, so `a:b` and `a,b` both land on `a_b` and each computed its delta against the other's
  baseline, inflating the counter on every flush and never recovering. And `collect()` documented an
  ordering it did not implement.

  Two more were resource defects rather than formatting ones. The StatsD TCP path ignored what `write`
  returned, so a far end that accepts the connection and stops reading made Node buffer every payload
  in this process: measured, twenty thousand writes held 193 MB, none of it freed while the connection
  stayed open. And the cardinality cap bounded how many series a counter held but nothing about how
  large one was, so a thousand legal series still made a scrape as large as the caller's labels were
  long; dimension values are now truncated at ingest, where the truncated value becomes the series
  identity and the two exporters cannot be handed series that render identically.

  A third pass asked where the guarantees stop rather than what an input renders as or costs, and found
  four more. Two were false sentences in the README about behaviour that was already correct, and both
  concern a boundary. `sensitive_redactions_total` covers **one isolate**, not the process: measured, a
  worker thread rendering five markers left a main-thread collector reporting zero, which inverts the
  headline number for anyone whose real work happens in a worker pool. A collector plus a StatsD
  exporter per worker composes, measured, because the agent sums the deltas; a Prometheus endpoint does
  not, because it exports only the isolate serving it. And the stated reason core is a peer dependency
  was backwards: two physical copies of core **share** the observer registry, because core keys it on
  `Symbol.for()`, so redactions from both are counted; what does not survive is `recordRefusal`, which
  recognises a refusal by `instanceof` and silently misses the other copy's. Both are now asserted,
  which rule R6 asks for anyway. The other two were unvalidated configuration: `flushInterval` and
  `maxPacketSize` accepted zero, negative and `NaN`, and `setInterval` turns any of those into a
  one-millisecond timer rather than an error, so the mistake shipped as a flush loop; and both
  exporters accepted a non-collector and failed at the first scrape instead of at boot.

  A fourth pass added benchmarks and asked what recording costs, which found the largest defect of the
  lot. Series were held in one `Map` keyed on the dimension values joined into a length-prefixed
  composite, and that cost about 450 ns per redaction against a rendering core prices at 17 to 26 ns.
  The expense is not the string building, it is the hashing: a freshly built key has no cached hash, so
  every lookup hashes the whole string, where the dimension values are repeated strings V8 has already
  hashed. Measured over three dimensions, 96 ns to build a key, 257 ns to build it and look it up, and
  12 ns to walk three nested maps and build nothing. The counter now holds series in nested maps, one
  level per dimension: `inc` into an existing series went from 1022 ns to 16 ns in a tight loop, and
  the collector's end-to-end cost from about 450 ns to about 70 ns over a no-op observer. The shape is
  collision-free by construction too, rather than needing the length prefix to earn it.

  That rewrite changed one behaviour and three existing tests caught it. The composite key coerced its
  inputs, so a non-string label, which core permits, threw on the way into the key and was counted as a
  recording error; a trie has no such step and would have stored it, moving the failure to export time
  where it is a broken `/metrics` response rather than a counted error. The check is explicit now, in
  the one function every caller-supplied dimension passes through.

  Eleven of the twelve were found by review after the suite was already green: four past 100 passing
  tests, two past 109, three past 114, one past 129. Each has a test confirmed red against the unfixed
  code, except the two that were wrong sentences rather than wrong lines, whose tests pin the measured
  behaviour instead.

  StatsD goes out over `node:dgram` and `node:net`, so both exporters ship in one package with no
  third-party runtime dependency, against the design's proposal to split them. `collect()` is the
  public seam between collection and export, and a CloudWatch or OpenTelemetry exporter needs nothing
  else from a collector.

  Rule R6 does not apply to the collector, which is where the design was wrong about it: a subscriber
  is not a singleton. There is no process-global collector to reconfigure, nothing for a duplicate
  install to split, and no reset to gate. Two collectors in one process are two independent sets of
  numbers, which is what lets this package and a future OpenTelemetry one run side by side.

  In core, `trackedRefCount()` becomes the public `trackedInstanceCount()`, which is the only new
  export. The gauge over it is `sensitive_values_tracked` rather than the design's
  `sensitive_values_active{class}`, on both counts deliberately: the `WeakRef` set is pruned by a
  `FinalizationRegistry` that needs at least two GC cycles and two macrotask turns, so `active` is a
  claim the number cannot support, and a per-class split needs a `deref()` on every entry, which keeps
  its target alive to the end of the job. A gauge that extended the life of what it measured would be a
  strange thing to put in a memory-hygiene metric.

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
