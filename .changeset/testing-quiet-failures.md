---
'@platform-sec/sensitive-string-testing': minor
---

A failing leak check no longer prints the secret it found. Before, several failure messages could
still show the value or a recognisable part of it, and CI logs keep them:

- `.not.toRevealAs(x)` quoted `x`, which is the secret whenever that assertion fails.
- A value used as a property key appeared in the reported path.
- A second copy cut off by the context window, or an encoded copy (base64, base64url, hex, percent
  or JSON escaping), appeared in the context.
- `expectRedacted()` previewed output and a policy rendering that contained the value.

The context and path are now masked: every occurrence of the value, of each encoding of it, and of
any run of six or more characters shared with one, is replaced with `[LEAKED VALUE]`,
`[LEAKED VALUE as base64]` (and so on) or `[PART OF LEAKED VALUE]`. A shared run can mask an
ordinary word too. `toRevealAs` reports the two lengths and where the strings first differ. A leak
report gives the offset, and `LeakLocation` has a new `offset` field.

`expect.toRevealAs(raw)` used asymmetrically inside a failing `toEqual` is still printed by the
test runner with its argument. Use the matcher form instead.
