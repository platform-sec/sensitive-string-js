---
'@platform-sec/sensitive-string-drizzle': minor
'@platform-sec/sensitive-string-typeorm': minor
---

**Breaking.** The resets of each package's process-wide state are exported from a new `/testing`
subpath alone: drizzle's `resetClassifiedColumnNames()` and `resetPlainWriteReports()`, and
typeorm's `resetPlainWriteReports()`. `resetClassifiedColumnNames()` forgets every column the
package built, which turns `sensitiveLogger`'s parameter censor off for them, so a logged parameter
of such a column prints its value; on the root, a call in application code looked like any other
import. Change a test's import:

```ts
import { resetClassifiedColumnNames } from '@platform-sec/sensitive-string-drizzle/testing';
```

`classifiedColumnNames()`, still on drizzle's root, returns a copy of the names: it returned the live
set the logger censors by, which a cast could clear to the same effect.

Nothing gates the functions: code that imports the subpath can still call them.
