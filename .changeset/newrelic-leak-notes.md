---
'@platform-sec/sensitive-string-newrelic': patch
---

The README lists what the leak matrix found outside the attribute settings: a raw value in a
custom event's attributes, in a log event, in `labels`, and in the agent's log at trace level
is sent as it is. An outbound call's query string is captured at stock settings and is removed
by the `request.parameters.*` exclude this package already generates.
