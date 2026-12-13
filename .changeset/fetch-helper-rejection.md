---
'@platform-sec/sensitive-string-fetch': patch
---

A refused request no longer ends the process when the caller handles only `.json()`, `.text()`
or `.arrayBuffer()`. The helpers awaited an inner promise, so the promise `sensitiveFetch()`
returned was rejected with nothing holding it, and Node exited on the unhandled rejection even
though the caller had caught the helper's.
