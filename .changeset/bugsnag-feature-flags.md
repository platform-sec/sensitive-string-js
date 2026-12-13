---
'@platform-sec/sensitive-string-bugsnag': patch
---

A scrubbed event keeps its feature flags. The scrubber read the flags in the shape
`getFeatureFlags()` returns (`{ featureFlag, variant }`) and handed them back to
`addFeatureFlags()`, which takes `{ name, variant }`, so no flag had a name and every scrubbed
event went out with none. A wrapped value used as a variant is still sent as its marker. A raw
secret in a variant is sent as it is, like any other value with no key name, unless a value
pattern matches it.
