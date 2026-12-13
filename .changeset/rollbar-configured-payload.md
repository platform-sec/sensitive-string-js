---
'@platform-sec/sensitive-string-rollbar': patch
---

The `payload` option given to `withSensitiveScrubbing()` is scrubbed before Rollbar sees it.
Rollbar copies the constructor's options into `notifier.configured_options` after every
transform, so `payload: { custom: { password } }` was censored in `custom` and sent verbatim in
that copy, on every occurrence. If the option cannot be scrubbed, construction throws
`RollbarScrubbingError`.

A wrapped value passed as the custom argument (`rollbar.error(err, value)`) no longer leaves its
label at the payload root. Rollbar copies the custom data's keys onto the root, so the label
arrived as `data.label`, where `reportLabels: false` did not reach it.
