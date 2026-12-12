---
'@platform-sec/sensitive-string-scrub': patch
'@platform-sec/sensitive-string-sentry': patch
'@platform-sec/sensitive-string-bugsnag': patch
'@platform-sec/sensitive-string-rollbar': patch
'@platform-sec/sensitive-string-datadog': patch
'@platform-sec/sensitive-string-newrelic': patch
'@platform-sec/sensitive-string-llm': patch
'@platform-sec/sensitive-string-metrics': patch
---

The scrubbing, APM, LLM and metrics integrations read their options through `ownOptions()`, so an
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
