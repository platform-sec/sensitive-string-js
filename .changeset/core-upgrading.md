---
'@platform-sec/sensitive-string-core': minor
---

Upgrading from 0.6:

- Upgrade `@platform-sec/sensitive-string-zod` and `@platform-sec/sensitive-string-testing` to 0.3
  with core. Their 0.2 releases declare core `^0.6.0`. Upgrading core alone in an existing tree only
  warns, with npm and with pnpm, but npm then refuses the result: every later npm install in that
  project fails with `ERESOLVE`, `npm ci`, a fresh install and adding an unrelated package alike.
  pnpm keeps warning. The 0.2 releases still work against core 0.7, but zod
  0.2 strips a wire field it does not list, where 0.3 reports it as an issue.
- Core now loads `@platform-sec/sensitive-string-lite`, a peer dependency declared `^0.7.0`. npm 7
  and later and pnpm 8 and later install it with core. Yarn (classic and later) does not, and nor
  does npm with `--legacy-peer-deps` or pnpm with `auto-install-peers=false`: add it yourself, or
  core fails to load with `Cannot find module '@platform-sec/sensitive-string-lite'` (under Yarn
  Plug'n'Play, a message that the peer is not provided).
- Services on 0.6 and 0.7 can exchange `serialize()` and worker payloads in both directions during a
  rolling upgrade: the wire format is unchanged, and expiry, restrictions and destinations are
  enforced on either side. The one exception is a label longer than 256, counted as a string's
  `length` counts (most emoji are two), which 0.6 accepted and a 0.7 receiver refuses. 0.7 also
  refuses one at construction, with a `RangeError`: code that builds labels from input, such as a
  URL, should bound them before the upgrade.
- Code that matches an error message on `SensitiveString.<operation>` needs the bare operation name
  (`matchAll requires ...`), and `equals()` and `hmac()` now say "a sensitive value" where they said
  "a SensitiveString". The refusals of the expiry, the reveal limits, revocation, the
  environment and destination restrictions and `releasedBy` now extend `GuardRefusal`, which extends
  `SensitiveStringError`, so `instanceof SensitiveStringError` holds as before for every error.
- Some input 0.6 accepted is now refused or cut short. The other entries for this release list it,
  most of it under the input bounds and the guards. Two changes are listed only here. `equals()`
  throws a `TypeError` for a comparand that is neither a string nor a sensitive value. A log record
  nested 2000 or more levels deep is written with `'[Too deep]'` in place of what lies below the
  2000th level. 0.6's `sensitiveFormat()` wrote such a record whole until it ran out of stack (from
  about 2300 levels in a fresh process, more in one running a while), and then called `onError` and
  replaced the line with `[sensitive-format-error]`.
