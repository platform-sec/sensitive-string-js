---
'@platform-sec/sensitive-string-undici': patch
---

A dispatcher built with undici's `interceptors.redirect` no longer follows redirects inside a
request the wrapper is following itself. Before, that dispatcher followed the hop within the one
`request()` call. That bypassed the redirect policy and the gate, and sent an `x-api-key` and a
value bound to the first host on to a second host. The wrapper now passes `maxRedirections: 0`
unless its policy is `'client'`.
