---
'@platform-sec/sensitive-string-env': patch
'@platform-sec/sensitive-string-llm': patch
'@platform-sec/sensitive-string-scrub': patch
'@platform-sec/sensitive-string-http': patch
---

Four marker checks looked only for the default `[REDACTED:` shape. A deployment that registered a
policy rendering its own marker, or a class bound with such a policy, could therefore stringify a
value into a marker that passed every one of them. Each check now also uses
`containsRedactionMarker()`, which derives the marker from every registered and bound policy:

- `toChildEnv()` and `carriesRedactionMarker()` in sensitive-env;
- the `sendToExternal()` refusal and `hasRedactionMarker()` in sensitive-llm;
- the `markersSeen` count in sensitive-scrub's report, which counts a custom marker once per
  string;
- `findMarker()` in sensitive-http's `/testing`, so a "no marker" assertion fails on one.

A policy whose marker depends on the value is found only if it declares a `markerPattern`.
