---
'@platform-sec/sensitive-string-got': patch
---

A redirect that got follows itself goes back through the gate under the new host. Before, got
re-sent what the first hop had revealed for the first host. With `allowedHosts` naming a second
host, an `x-api-key` bound with `destinations` to the first host reached the second. A 307 also
re-sent a wrapped body to another host with no check at all. Each hop now reveals again under
its own host and hop number, so a bound value is refused there. A refusal is surfaced as itself
and is not retried.
