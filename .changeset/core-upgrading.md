---
'@platform-sec/sensitive-string-core': minor
---

Upgrading from 0.6:

- Upgrade `@platform-sec/sensitive-string-zod` and `@platform-sec/sensitive-string-testing` to 0.3
  with core. Their 0.2 releases declare core `^0.6.0`. Upgrading core alone in an existing tree only
  warns, with npm and with pnpm, but npm then refuses the result: `npm ci` on that lockfile, and a
  fresh `npm install`, fail with `ERESOLVE`. The 0.2 releases still work against core 0.7, but zod
  0.2 strips a wire field it does not list, where 0.3 reports it as an issue.
- Core now loads `@platform-sec/sensitive-string-lite`, a peer dependency declared `^0.7.0`. npm 7
  and later and pnpm 8 and later install it with core. Yarn (classic and later) does not, and nor
  does npm with `--legacy-peer-deps` or pnpm with `auto-install-peers=false`: add it yourself, or
  core fails to load with `Cannot find module '@platform-sec/sensitive-string-lite'` (under Yarn
  Plug'n'Play, a message that the peer is not provided).
- Services on 0.6 and 0.7 can exchange `serialize()` and worker payloads in both directions during a
  rolling upgrade: the wire format is unchanged, and expiry, restrictions and destinations are
  enforced on either side. The one exception is a label longer than 256, counted as a string's
  `length` counts (an emoji is two), which 0.6 accepted and a 0.7 receiver refuses.
- Code that matches an error message on `SensitiveString.<operation>` needs the bare operation name
  (`matchAll requires ...`). The refusals of the expiry, the reveal limits, revocation, the
  environment and destination restrictions and `releasedBy` now extend `GuardRefusal`, which extends
  `SensitiveStringError`, so `instanceof SensitiveStringError` holds as before for every error.
- Two behaviours changed on input 0.6 handled differently. `equals()` throws a `TypeError` for a
  comparand that is neither a string nor a sensitive value. A log record nested more than 1000
  levels deep is written with `'[Too deep]'` in place of what lies below, where `sensitiveFormat()`
  used to call `onError` and replace the line with `[sensitive-format-error]`.
