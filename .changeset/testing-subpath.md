---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
'@platform-sec/sensitive-string-drizzle': minor
'@platform-sec/sensitive-string-typeorm': minor
---

**Breaking.** The five resets of the process-wide state, `resetPolicies()`, `resetEnvironmentInfo()`,
`resetMemoryHygiene()`, `resetSealing()` and `resetRedactionMarkerCache()`, are exported from a new
`/testing` subpath of lite and of core alone: core's root no longer exports them, lite's
`/registry`, `/environment`, `/hygiene`, `/sealing` and `/redaction-marker` no longer do, and
drizzle and typeorm no longer re-export `resetRedactionMarkerCache()`. Each undoes a decision the
application made for the whole process, `resetSealing()` making every sealed value unreadable, and
an import of `@platform-sec/sensitive-string-core/testing` in application code is something a
review can see. Change a test's import:

```ts
import { resetPolicies } from '@platform-sec/sensitive-string-core/testing';
```

Nothing gates the functions: code that imports the subpath can still call them.
