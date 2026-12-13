---
'@platform-sec/sensitive-string-datadog': patch
---

The tag rules now apply to span events, span links and trace tags as well as to the span's
tags. On dd-trace 6.24.0, a raw value under a denied key in `span.addEvent()`,
`recordException()` or `addLink()` attributes, or in inbound baggage copied to the trace by
`baggageTagKeys`, reached the agent intact while the same key on a tag was censored. These are
read through dd-trace's internal fields, as `getTags()` is, and every read is guarded.
