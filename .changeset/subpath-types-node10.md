---
'@platform-sec/sensitive-string-drizzle': patch
'@platform-sec/sensitive-string-env': patch
'@platform-sec/sensitive-string-http': patch
'@platform-sec/sensitive-string-scrub': patch
'@platform-sec/sensitive-string-secrets': patch
'@platform-sec/sensitive-string-sops': patch
'@platform-sec/sensitive-string-testing': patch
---

Each subpath's types resolve under TypeScript's node10 resolution, the default of a project that
sets only `"module": "commonjs"`, through a `typesVersions` map. Such a project could not import a
subpath's types before, and a consumer of vault lost the type it imports from `secrets/write`.
