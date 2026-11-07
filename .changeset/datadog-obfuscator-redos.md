---
'@platform-sec/sensitive-string-datadog': patch
---

Re-take the reproduced query obfuscator from `dd-trace` 6.24.0, because the 6.14.0 copy put a fixed
ReDoS back into a patched agent.

`composeQueryObfuscation()` installs `DD_QUERY_OBFUSCATION_DEFAULT` in place of the agent's own
default. The copy was the 6.14.0 pattern, which GHSA-x94g-w73q-hpcw fixed in 6.20.1: its JWT
branch could start at every `eyJ` in a run of them, so the work grew with the square of the query's
length (40 KB took 1.1 s). On 6.20.1 or later the package replaced the fixed default with the
vulnerable one. The new copy is linear on the same input and also carries the agent's widenings:
`old`/`new` password prefixes, `-` as a separator, `app_key` and `application_key`, JWTs that do
not start mid-word, and `ssh-dss` and `ecdsa` keys.
