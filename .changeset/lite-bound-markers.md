---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
---

`containsRedactionMarker()` and `redactionMatchers()` recognise what a class bound with policies of
its own renders, from `createSensitive({ policies })` or `bindSensitive()`, a `markerPattern`
included. They read the registry only, so a value of such a class turned into its marker
(`${value}` in a header, a column or an environment variable) passed every guard built on them:
`sensitive-http` sent `Bearer [api-key]`, and the data-layer and secrets write guards would have
stored it.
