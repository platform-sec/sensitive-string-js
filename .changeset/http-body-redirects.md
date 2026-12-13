---
'@platform-sec/sensitive-string-http': patch
'@platform-sec/sensitive-string-fetch': patch
'@platform-sec/sensitive-string-axios': patch
'@platform-sec/sensitive-string-ky': patch
'@platform-sec/sensitive-string-got': patch
'@platform-sec/sensitive-string-undici': patch
---

A cross-origin 307 or 308 that would re-send a wrapped request body is refused with
`RedirectWouldResendCredentialError` even when no `allowedHosts` is configured. Before, a request
whose only credential headers were ones the client strips was left to the client's own redirect
handling. The client re-sent the body to the second origin with no gate check, including a value
bound with `destinations` to the first host. This was measured through fetch, axios and ky.

A wrapped value in the body now makes the wrapper follow the hops itself. It drops only the
headers the client would have dropped at the origin boundary. A 301, 302 or 303 drops the body
and still follows. Naming the host in `allowedHosts` lets the body follow, and the hop reveals
again under that host.
