# Releasing

SensitiveString packages release independently. A change to one provider or framework adapter does
not force unrelated packages to take a new version, while Changesets still propagates an internal
release when a dependency range must change.

## Why independent versions

The packages have different compatibility surfaces and release cadences. Lockstep releases would
make an AWS-only fix look like a new Express, Sentry, and Kubernetes release. Independent versions
make each package's history and stability legible to its users.

There are two costs:

- A cross-package feature can produce several versions and tags in one release.
- Before 1.0, `^0.1.0` does not accept `0.2.0`. A core minor release therefore requires patch
  releases of dependents whose peer ranges must expand.

The second cost is intentional. Publishing those dependent patches prevents npm from reporting a
peer conflict even when the dependent's own implementation did not change.

The current package graph makes the practical impact predictable:

| Proposed change                                | Expected releases in the current graph              |
| ---------------------------------------------- | --------------------------------------------------- |
| Patch `sensitive-core` from `0.5.0` to `0.5.1` | Core only; `^0.5.0` still accepts it                |
| Minor `sensitive-core` from `0.5.x` to `0.6.0` | Core plus its 37 direct dependents                  |
| Minor `sensitive-http` from `0.1.x` to `0.2.0` | HTTP plus its five client wrappers                  |
| Patch or minor a leaf provider or adapter      | That package only                                   |
| Change several public packages together        | Selected packages plus only out-of-range dependents |

That means independent versions buy the most for leaf packages, which make up most of this
workspace. A pre-1.0 core minor still looks close to a lockstep release because almost every package
peers on core; that is a property of the compatibility graph, not a reason to give unrelated leaf
changes new versions forever.

### The one fixed group

`sensitive-core` and `sensitive-lite` are the exception to independent versions: they form a
`fixed` group in `.changeset/config.json`, so a changeset for either moves both to the same version.
`SensitiveString` is lite's base class bound through capabilities only lite can mint, so a core
release can need a lite feature of the same release, and a version number that always matches is
how a user tells that the two they installed belong together. Core declares lite as a peer
dependency, so a package manager normally installs one copy of the base class and a value from
either passes the other's checks. A second copy at another path refuses to load, with
`DuplicateCopyError`. Releasing one of the pair releases both, the price of that guarantee. The
peer range starts at the shared version (`^0.7.1` for 0.7.1), so a core release cannot be paired
with an older lite: changesets moves the range only when the new version falls outside it, so
`pnpm release:version` rewrites it with `scripts/fixed-peer-floors.mjs --write`, and
`pnpm release:check` fails a floor that does not match.

## Contributor workflow

For a user-visible change, run:

```bash
pnpm changeset
```

Select every package whose own public behavior changed and choose its SemVer impact. Do not select
packages merely because they depend on one of those packages; Changesets computes required internal
range updates. Commit the generated `.changeset/*.md` file with the implementation.

Changes that cannot affect a published package, such as CI-only or documentation-only edits, do not
need a changeset.

### Granularity

A changeset describes an intent, not a commit. When work in progress grows a follow-up fix, amend
the changeset that already covers it rather than adding a second file. Only work that has already
been released needs a changeset of its own.

The history behind core `0.5.0` shows why. `sensitive-core` took 28 behaviour-changing commits
before its first release, which one changeset per commit would have turned into 28 core versions.
Grouped by intent they are four, and those four are the versions it ships at: the API settling
(`0.2.0`), the string surface and its lifecycle (`0.3.0`), the substrate the integration packages
call (`0.4.0`), and the adversarial hardening pass (`0.5.0`).

This matters most for `sensitive-core`, which 37 of the other 39 packages declare as a peer
dependency (the ESLint plugin and `sensitive-lite` are the exceptions). While core is below 1.0, every `minor` release falls
outside a dependent's `^0.x.y` range, so Changesets versions the whole dependent set, and every
allowlisted dependent is republished. Four core releases cost four of those
sweeps; 28 would cost 28.

## Version Packages pull request

After changesets reach `main`, the Version Packages workflow maintains one pull request by running:

```bash
pnpm release:version
```

Enable **Settings > Actions > General > Allow GitHub Actions to create and approve pull requests**
for the repository; the workflow cannot create its branch and pull request without that setting.

That command consumes the pending changesets and updates package manifests, package changelogs,
internal ranges, the lockfile, and the ESLint plugin's hand-written `meta.version`
(`scripts/source-versions.mjs`, which `pnpm release:check` also runs as a check). These files are reviewed and committed together. Do not manually
edit a package version or a generated package changelog during normal release preparation.

Review the pull request for:

1. The intended direct package bumps.
2. Any dependent patch bumps and peer-range changes, especially after a pre-1.0 minor bump.
3. One changelog entry for every new package version.
4. A lockfile that agrees with the manifests.
5. Passing CI and `pnpm release:check`.

The root [`CHANGELOG.md`](CHANGELOG.md) remains the historical project-wide narrative. Package-level
`CHANGELOG.md` files generated by Changesets are the source for package release notes.

The bootstrap set `sensitive-core` at `0.5.0`, one version per wave of the development behind it,
and the other packages at `0.1.0`, which is what their history actually was. That starting point is
a bootstrap, not lockstep, and says nothing about later releases. Changesets pending since then move
core to `0.6.0` before anything is published, so `0.5.0` is a changelog entry and never an npm
version.

Core's `0.2.0` through `0.4.0` milestone entries were written directly into its `CHANGELOG.md`
rather than minted by Changesets, because minting them would have required four sequential
`changeset version` runs and dragged the 26 dependents to `0.1.4` with four range-bump entries
apiece. That exception applies to the bootstrap only. After the first publication, versions and
package changelogs come from the Version Packages pull request.

If a first public version should be different again, add and merge the changesets that express the
bump before dispatching a non-dry release. The publishing workflow deliberately does not infer
release maturity or choose a version on the maintainer's behalf.

## Release waves and the allowlist

Versioning and publication are paced separately. Every package is versioned by the Version Packages
pull request, but only the packages named in [`release-allowlist.json`](release-allowlist.json)
are published. A package that is not named is held: it stays on `main` at a committed version npm
does not have, Changesets keeps rewriting its internal ranges, and the wave that adds it publishes
exactly what is committed.

The list is cumulative. Add a package in the wave that first publishes it and never remove it, so the
list always means "on npm, or going there in this release". `pnpm release:check`, which CI runs,
enforces two rules against it:

- Every name is a public workspace package, named once.
- Every internal runtime dependency (`dependencies`, `optionalDependencies`, `peerDependencies`) of
  an allowlisted package is allowlisted too. A middle layer and the packages built on it therefore
  enter together or the layer goes first: `sensitive-string-axios` cannot be listed without
  `sensitive-string-http`.

A package that is not named is held by default, so a new package stays off npm until someone adds
it. One cost follows from holding a package: if it changes again before its wave, npm never sees
the version that was committed while it waited, and its changelog keeps an entry nobody can install.

## Trusted publishing

A package npm already has is published with no token. It names a trusted publisher on npmjs.com,
and npm accepts an OIDC upload for it only from a GitHub Actions run that matches. Until tokens are
disallowed on the package (below), npm also still accepts one from a token.

| Field | Value |
|---|---|
| Organization or user | `platform-sec` |
| Repository | `sensitive-string-js` |
| Workflow filename | `release.yml` |
| Environment | `npm-publish` |
| Allowed actions | `npm publish` on; `npm dist-tag` off, since the pipeline never runs `npm dist-tag` |

Every field is case-sensitive and must match exactly, and npm cannot edit a trusted publisher once
created. Renaming the workflow file or the environment therefore breaks publication for every
package until each trusted publisher is deleted and recreated, within 2 days of the next release.
Renaming the workflow file also needs the Cosign `--certificate-identity-regexp` pattern in
`release.yml`, which names the file, updated in both places it appears.
Each manifest's `repository.url` must also name this repository exactly, which `pnpm release:check`
enforces. The exchange needs npm 11.5.1 or newer, which the release workflow installs (`NPM_VERSION`)
because Node 22 bundles npm 10; the dry run uses the same npm as the upload.

A trusted publisher can only be attached to a package that already exists, so a name npm has never
seen gets its first version from the `NPM_TOKEN` secret instead. `scripts/publish-release-bundle.mjs`
asks the registry which case each package is in and hands the token to the one npm process that
publishes a new name. Every other publish runs with no token, because npm falls back to one when the
OIDC exchange fails, and a fallback would turn a missing trusted publisher into a green run. The
script rebuilds npm's environment for that, so a token the job sets in `NODE_AUTH_TOKEN` or an
`npm_config_*` variable never reaches it. A token written into an npmrc file would, which is what
disallowing tokens on the package closes. A dry run prints which route each package would take.

Three properties of a trusted publisher decide when to create one:

- **It stages by default.** A configuration may only run `npm stage publish` unless direct
  publishing is enabled on it. The publish job runs `npm publish`, so enable direct publishing, or the job is
  refused for that package.
- **A new one expires.** npm requires the first successful publish through a newly created
  configuration within 2 days, and one that misses the window can be neither used nor edited: delete
  it and create another. So create a package's trusted publisher in the same two days as a release
  that publishes a new version of it, not in advance. npm does not check a configuration when it is
  saved, so that release is also the first test of it.
- **It cannot precede the package.** `npm trust` refuses a package with no versions, and the website
  configures one from the package's own settings page.

Once a package has published through its trusted publisher, set its publishing access to require
two-factor authentication and disallow tokens. `NPM_TOKEN` can then no longer upload a version of
it, so for publishing the token is left able to create new names only.

A package's life, then: its wave publishes its first version on the token. Before its next version
is released, and within two days of that release, create its trusted publisher with direct
publishing enabled. After that release succeeds, disallow tokens on it. A package released again
with no trusted publisher fails the publish job with a message naming the fields to check.

npm ends direct publishing with granular tokens in January 2027. The first-publication route must
move to a stage-only token with a maintainer's 2FA approval by then. Packages already on trusted
publishing are unaffected.

## Performance against the last release

Before a release of core, run `pnpm build` and then `pnpm bench:release`. It measures
`SensitiveString` from the workspace against the tarball npm serves for a published version (0.6.1
unless `--baseline` names another), one operation per process, alternating the two for `--rounds`
rounds (7 by default), and fails when the ratio of any operation's median to the baseline's is over
its ceiling in `scripts/bench-release.mjs`. A wall clock describes the machine as much as
the code, so CI does not run it. Run it on a quiet machine, and once more before believing a failure.

The ceilings were set on 2026-12-11 for the release that splits out lite, after two performance
passes, at about 1.3 times what nine rounds measured then for an operation slower than 0.6.1, and
at 1.25 (1.35 for plain construction) for one at or under 0.6.1's cost. The one-minute load average was 0.96
before the run and 1.74 after it, and a second run the same evening at a similar load agreed within
about 10% on every row but the plain construction, which it put at 0.97. Each ratio is of the
unrounded medians, so it can differ in the second place from the quotient of the rounded figures:

| Operation | 0.6.1 | 0.7.0 candidate | Ratio | Ceiling |
| --- | --- | --- | --- | --- |
| Construct, no options | 174 ns | 139 ns | 0.80 | 1.35 |
| Construct, `ttl` and `maxReveals` | 193 ns | 495 ns | 2.56 | 3.35 |
| `reveal()` | 36 ns | 29 ns | 0.79 | 1.25 |
| `reveal()`, `ttl` and `maxReveals` | 99 ns | 152 ns | 1.54 | 2.0 |
| `equals()`, credential | 5.6 us | 5.4 us | 0.98 | 1.25 |
| `substring()` five deep | 400 ns | 543 ns | 1.36 | 1.75 |
| `serialize()` | 56 ns | 59 ns | 1.06 | 1.5 |
| `serialize()`, `ttl` | 128 ns | 324 ns | 2.52 | 3.5 |
| `deserialize()` | 192 ns | 240 ns | 1.25 | 1.7 |
| `deserialize()`, `ttl` | 537 ns | 1,100 ns | 2.05 | 2.75 |
| `isExpired()`, `ttl` | 44 ns | 67 ns | 1.51 | 2.0 |
| `concat()`, two values | 302 ns | 436 ns | 1.44 | 1.9 |
| `st` tag, two values | 741 ns | 879 ns | 1.19 | 1.55 |
| `redactInStructure()`, 10 rows | 11.3 us | 9.6 us | 0.84 | 1.25 |
| `checkClassifiedFieldsWrapped()`, 10 rows | 49.7 us | 12.3 us | 0.25 | 0.5 |
| Worker round trip, 3 values | 3.1 us | 3.4 us | 1.10 | 1.4 |
| `wrapSensitiveByPath()`, 1,000 fields | 880 us | 855 us | 0.97 | 1.25 |

A value with a deadline is where guards as objects still cost most: 0.6.1 kept the expiry and the
budget as fields of the value, and the release builds each as a guard with its own state, which
construction, `serialize()` and `deserialize()` all pay for. A reveal with a deadline reads the
clock, about 40 ns on the machine measured, as 0.6.1 did. The ceiling under 1 keeps a gain: the
wrapped-payload check stopped classifying leaves that are not strings, and a run that finds it back
at parity has lost that. Raise a ceiling only in a commit that says why the operation got
slower.

## Publishing

Merge the Version Packages pull request, then manually dispatch the Release workflow. Start with
`dry_run` enabled. The workflow:

1. Reads committed package versions and asks the npm registry which are unpublished, then narrows
   that list to the allowlist (`pnpm release:filter`). The run summary lists what was held.
2. Validates manifests, internal ranges, package changelogs, and the publish plan, and refuses a plan
   entry that is not allowlisted. The publish job repeats this on the signed bundle, so the filter is
   not the only thing keeping a held package off npm.
3. Builds and packs the exact tarballs in dependency order, and has npm dry-run the upload of each
   one, which must report that tarball's own integrity.
4. Signs those tarballs with keyless Cosign and verifies the signatures.
5. In a real run, publishes those same signed bytes with npm provenance
   (`scripts/publish-release-bundle.mjs`), then reads each version back from the registry and fails
   unless its integrity is the signed tarball's. A re-run skips a version npm already holds with
   matching bytes and fails on one whose bytes differ.
6. Creates package-specific git tags and one GitHub release for the publication batch.

The workflow never calculates or writes a version. If a version, range, changelog, or lockfile is
wrong, repair it through the Version Packages pull request before publishing. A release also refuses
to proceed while any unconsumed changeset remains on `main`.

The `npm-publish` GitHub environment should require maintainer approval and holds the `NPM_TOKEN`
secret, which the publish job uses only for a package's first version (see
[Trusted publishing](#trusted-publishing)). Every other version authenticates through trusted
publishing. The publish job's OIDC identity also signs the npm provenance, and the sign job's, from
the same workflow, signs the Cosign signatures. Real publication is additionally restricted to a workflow dispatched from `main`; dry runs may be
used on another ref while testing release automation.

Changesets v3 is pinned exactly. Its release-plan and version behavior are used directly, while the
repository's `release:pack` compatibility script supplies the one operation its built-in pack command
cannot perform through the project's pinned pnpm 9. Review that boundary before upgrading either
tool.

The single batch release is deliberate. Package tags still use the standard `name@version` form,
but one GitHub release prevents the existing SBOM and SLSA workflows from rebuilding and attaching
the entire workspace once for every package in the same batch.
