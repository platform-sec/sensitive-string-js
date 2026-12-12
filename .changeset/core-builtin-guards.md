---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

The package's own constraints are guards now: revocation, the expiry, the reveal limits,
`restrictions`, `destinations` and `releasedBy` run as guards of reserved kinds, ahead of every other
guard in their slot, and `guardsOf()` lists them. `revocationGuardKind`, `ttlGuardKind`, `budgetGuardKind`,
`environmentGuardKind`, `destinationGuardKind` and `releaseGuardKind` are exported from the lite package's subpaths,
with `ttlGuard()`, `budgetGuard()`, `environmentGuard()`, `destinationGuard()` and `releaseGuard()`,
for a class from `createSensitive()`. `SensitiveString.deserialize()` now refuses a payload field no kind owns with
`UnknownWireFieldError`, where it used to ignore one, including `maxReveals` and the renewal fields a
payload was never allowed to set.
