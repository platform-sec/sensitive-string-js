---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

**Breaking for credentials.** `match()`, `matchGroups()`, `matchAll()`, `split()`, `replace()` and
`replaceAll()` are partial queries now, governed by the policy's `allowPartialQueries` like
`test()` and `startsWith()`, so a default `credential` refuses them before anything is read or
audited. Each answered a content question the policy said a credential does not answer:
`match(/^s/)` returned a match where `match(/^x/)` returned `null`, `split()` returned a different
number of parts, and a guess replaced by nothing changed the result's length, whatever the type of
the search argument. A `sensitive` value is unaffected, and a credential class whose policy sets
`allowPartialQueries: true` keeps them. `substring()`, `slice()`, `charAt()` or `at()` followed by
`equals()` still confirms a guessed prefix, or any one position, of a credential: comparing a
credential is what `equals()` is for, and the README says so.
