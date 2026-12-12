---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
---

A `serialize()` payload met by `safeLog`, `safeStringify`, `redactInStructure` or `redactCopy` is
rendered `[REDACTED:<class>]` when the registry's policy for its class renders from the value, as
`deterministicRedaction()` does. Before this the walk rendered it with that policy, so a payload
from a `createSensitive()` class whose own policy renders a constant got the registry's correlation
tag: the wire does not record which class serialized it. A `SensitiveString` payload under
deterministic redaction loses its tag in log output for the same reason. A payload under a constant
policy renders as before.
