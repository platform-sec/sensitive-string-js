---
'@platform-sec/sensitive-string-core': minor
---

Upgrading from 0.6:

- Upgrade `@platform-sec/sensitive-string-zod` and `@platform-sec/sensitive-string-testing` to 0.3
  with core. Their 0.2 releases declare core `^0.6.0`. Upgrading core alone in an existing tree only
  warns, with npm and with pnpm. npm 8 and later then refuse the result: every later install that
  leaves the 0.2 packages in place fails with `ERESOLVE`, `npm ci`, a fresh install and adding an
  unrelated package alike. Do not clear that with `--legacy-peer-deps`, which npm's message
  suggests: it removes the lite package core needs (next entry). pnpm warns when the dependency
  changes (`pnpm add`, `pnpm update`) and is silent on a later `pnpm install` from the lockfile,
  `--frozen-lockfile` included, so nothing in CI says the 0.2 packages are still there. The 0.2
  releases still work against core 0.7, but zod 0.2 strips a wire field it does not list, where 0.3
  reports it as an issue.
- Core now loads `@platform-sec/sensitive-string-lite`, a peer dependency declared `^0.7.0`. npm 7
  and later and pnpm 8 and later install it with core. Yarn (classic and later) does not, and nor
  does npm with `--legacy-peer-deps` or pnpm with `auto-install-peers=false`: add it yourself, or
  core fails to load with `Cannot find module '@platform-sec/sensitive-string-lite'` (under Yarn
  Plug'n'Play, a message that the peer is not provided).
- Services on 0.6 and 0.7 can exchange `serialize()` and worker payloads in both directions during a
  rolling upgrade: the wire format is unchanged, and expiry, restrictions and destinations are
  enforced on either side. Two things 0.6 accepted a 0.7 receiver refuses: a label longer than 256,
  counted as a string's `length` counts (an emoji is two or more), and a payload carrying a field
  `serialize()` did not write, such as one a gateway added in transit (see the guards entry). 0.7
  also refuses a long label at construction, with a `RangeError`: code that builds labels from
  input, such as a URL, should bound them before the upgrade.
- Code that matches an error message on `SensitiveString.<operation>` needs the bare operation name
  (`matchAll requires ...`), and `equals()` and `hmac()` now say "a sensitive value" where they said
  "a SensitiveString". The refusals of the expiry, the reveal limits, revocation, the
  environment and destination restrictions and `releasedBy` now extend `GuardRefusal`, which extends
  `SensitiveStringError`, so `instanceof SensitiveStringError` holds as before for every error.
- Some input 0.6 accepted is now refused or cut short. The other entries for this release list most
  of it, under the input bounds and the guards. Two changes matter most to an upgrade. `equals()`
  throws a `TypeError` for a comparand that is neither a string nor a sensitive value. A log record
  nested more than 2000 levels deep is written with `'[Too deep]'` in place of what lies below the
  2000th level. 0.6's `sensitiveFormat()` wrote such a record whole until it ran out of stack (a
  little past 2100 levels in a fresh process, depending on the Node version, and later in one
  running a while), and then called `onError` and replaced the line with `[sensitive-format-error]`.
