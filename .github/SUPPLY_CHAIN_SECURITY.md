# Supply Chain Security

This document describes the supply chain security measures implemented in this project to protect against dependency vulnerabilities, malicious packages, and supply chain attacks.

## Overview

As a security-critical library handling sensitive data, this project implements defense-in-depth supply chain security:

1. **Dependency and License Review** - Automated review of pull-request dependency changes
2. **Vulnerability Scanning** - Continuous monitoring for known CVEs
3. **Static Analysis** - CodeQL security scanning for code vulnerabilities
4. **Cosign Signing** - Keyless signatures over exact publication tarballs
5. **SLSA Provenance** - SLSA Build Level 2 provenance for the exact signed and published tarballs
6. **Release Integrity** - Committed versions, validated ranges, and byte-preserving publication
7. **SBOM Generation** - Software Bills of Materials for transparency
8. **Lockfile Enforcement** - Reproducible installs with frozen dependencies

## Security Workflows

### 1. Dependency Review (Pull Requests)

**Workflow**: [`workflows/dependency-review.yml`](workflows/dependency-review.yml)
**Trigger**: Every pull request to `main`
**Purpose**: Block malicious or vulnerable dependencies before they enter the codebase

**What it checks**:
- ✅ Known vulnerabilities (CVEs) with moderate+ severity
- ✅ License compatibility (blocks GPL, LGPL, AGPL)
- ✅ OpenSSF Scorecard ratings (security posture)
- ✅ Deprecated or abandoned packages
- ✅ Packages with no license information

**Allowed licenses**: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD
**Blocked licenses**: GPL-2.0, GPL-3.0, LGPL-2.0, LGPL-2.1, LGPL-3.0, AGPL-3.0

**How to fix failures**:
```bash
# Review the dependency causing the issue
pnpm why <package-name>

# Remove problematic dependency
pnpm remove <package-name>

# Find alternative packages with better security/licensing
```

### 2. Security Audit (CI Pipeline)

**Workflow**: [`workflows/ci.yml`](workflows/ci.yml) (security-audit job)
**Trigger**: Every push and pull request
**Purpose**: Detect vulnerabilities in existing dependencies

**What it checks**:
- 🔍 **pnpm audit**: Known vulnerabilities in dependency tree
- 🔍 **Lockfile integrity**: Ensures `pnpm-lock.yaml` is in sync
- 🔍 **Malicious packages**: Pattern-based detection of suspicious package names
- 🔍 **Critical vulnerabilities**: Fails build if critical CVEs found
- ⚠️ **High vulnerabilities**: Warns but doesn't block (requires review)

**Severity thresholds**:
- **Critical**: ❌ Build fails immediately
- **High**: ⚠️ Warning logged, manual review required
- **Moderate/Low**: Logged for tracking

**Fixing audit failures**:
```bash
# View detailed audit report
pnpm audit

# Update specific package
pnpm update <package-name> --latest

# Update all dependencies (use with caution)
pnpm update --latest

# If no fix is available, check for patches or alternatives
pnpm audit --fix
```

### 3. CodeQL Security Scanning

**Workflow**: [`workflows/codeql.yml`](workflows/codeql.yml)
**Trigger**: Push to main, pull requests, weekly schedule (Mondays 00:00 UTC)
**Purpose**: Static analysis to detect security vulnerabilities in source code

**What it detects**:
- 🔐 SQL injection vulnerabilities
- 🔐 Cross-site scripting (XSS)
- 🔐 Command injection
- 🔐 Path traversal
- 🔐 Insecure randomness
- 🔐 Hardcoded credentials
- 🔐 Timing attacks
- 🔐 And 200+ other security issues

**Query suites**:
- `security-extended`: Comprehensive security checks
- `security-and-quality`: Security + code quality rules

**Reviewing findings**:
1. Go to **Security** → **Code scanning alerts** in GitHub
2. Review each alert's severity and remediation advice
3. Fix vulnerabilities before merging
4. Dismiss false positives with justification

### 4. Cosign Artifact Signing

**Workflows**: [`workflows/release.yml`](workflows/release.yml) (release artifacts) and
[`workflows/ci.yml`](workflows/ci.yml) (main-branch snapshots)
**Trigger**: Manual release dispatch, or a push to `main` for the CI snapshot
**Purpose**: Cryptographically sign npm package tarballs using Sigstore keyless signing

**What it does**:
- 📝 **Keyless signing**: Uses GitHub OIDC for identity, no key management required
- 📝 **Transparency log**: All signatures recorded in Rekor public transparency log
- 📝 **Certificate chain**: Fulcio-issued short-lived certificates tied to GitHub identity
- 📝 **Verification**: Automatic verification of signatures after signing

**Signing artifacts**:
- `*.tgz` - npm package tarballs
- `*.sig` - Detached cosign signatures
- `*.pem` - Signing certificates

The release workflow signs the tarballs produced from its validated publish plan, downloads that
same signed bundle in the publish job, verifies it again against `release.yml` on `main`, and passes
those tarball paths directly to npm. The publish script uploads only `packages/<file>` under the
name the pack step gives each package, so nothing outside the verified set can be published. The CI
sign job is an additional snapshot of all packages; it is not a release source of truth.

**Verifying signatures locally**:
```bash
# Install cosign
brew install cosign  # macOS
# or: go install github.com/sigstore/cosign/v2/cmd/cosign@latest

# Download an exact release bundle from a dry or real release run
gh run download <run-id> --name signed-release-bundle-<commit-sha>
cd signed-release-bundle/packages

# Verify signature
cosign verify-blob \
  --signature package.tgz.sig \
  --certificate package.tgz.pem \
  --certificate-identity-regexp \
    '^https://github\.com/OWNER/REPO/\.github/workflows/release\.yml@refs/heads/main$' \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  package.tgz
```

The pattern is anchored at both ends and names `main`. A dry run from another branch signs its
tarballs too, as that branch, and this check refuses them.

**Security properties**:
- ✅ Tamper-evident: Any modification invalidates the signature
- ✅ Non-repudiable: Signature tied to GitHub Actions workflow identity
- ✅ Transparent: All signatures publicly logged in Rekor
- ✅ No secrets: Uses OIDC workload identity, no key to steal

### 5. SLSA Provenance (Build Level 2)

**Workflow**: [`workflows/release.yml`](workflows/release.yml)
**Purpose**: Signed provenance for the exact tarballs a release publishes

Every published tarball has two provenance statements, both in the SLSA v1 format, both signed
through Sigstore by `release.yml`'s GitHub OIDC identity on `main`, and both about the tarball's own
bytes:

- **npm provenance**, made by `npm publish` in the publish job, which shows on the package's
  npmjs.com page and which `npm audit signatures` checks.
- **A GitHub attestation**, made by `actions/attest-build-provenance` in the `attest` job before
  publication, stored in the repository's attestations, and attached to the batch release as
  `<tarball>.provenance.sigstore.json`.

The provenance names the repository, the workflow file and ref, the commit and the run. The job
that builds and packs the tarballs (`prepare`) never holds an OIDC token, so the build cannot sign
provenance for itself; the attestation job installs nothing and runs only actions pinned by commit
SHA. GitHub's documentation puts artifact attestations made this way at SLSA v1 Build Level 2, and
at Level 3 only when the build and the attestation run in a reusable workflow, which this release
does not do.

The SLSA generic generator, which `slsa-provenance.yml` uses, could label the release Level 3, but it
must be referenced by a movable version tag rather than a commit SHA, and in `release.yml`, the
workflow file npm's trusted publisher names, a moved tag would run other code with the publishing
identity. It is not used there. `slsa-provenance.yml` rebuilds the packages from source on every push
to `main` and generates and verifies provenance for that rebuild; it attaches nothing to any release,
and no batch release made before December 2026 has provenance or SBOMs attached.

Verifying a release's provenance is under [Verifying Releases](#verify-slsa-provenance).

### 6. Release Integrity and Independent Versioning

**Workflows**: [`workflows/version-packages.yml`](workflows/version-packages.yml) and
[`workflows/release.yml`](workflows/release.yml)

Release intent is committed as Changesets. The Version Packages pull request consumes those files
and commits package manifests, package changelogs, internal dependency and peer ranges, and the
lockfile together. Packages version independently; a dependent receives a release only when its
declared range must change.

The release workflow does not calculate versions. It checks npm for committed versions that have not
been published, validates their manifests and changelogs, packs them in dependency order, and
publishes the exact signed tarballs. Each package gets a standard `name@version` git tag. One batch
GitHub release named `release-<run-id>` carries the tarballs, signatures, certificates, and checksum
file.

The same release carries each tarball's attestation bundles (build provenance and SBOM) and two
SBOMs per tarball. The release job attaches them itself, because the release is created with
`GITHUB_TOKEN`, and GitHub starts no workflow for an event that token causes. The attestations are
made before publishing, so a package reaches npm only once they exist.

The publish job, the one that holds the npm OIDC identity, installs no dependencies and runs no
pnpm: its scripts import only Node builtins, every action is pinned by SHA, and Harden-Runner blocks
egress to any host it does not list. No release job restores the pnpm cache. The release check that
needs dependencies runs in a job with no OIDC token and no write permission.

See [`../RELEASING.md`](../RELEASING.md) for contributor, review, dry-run, and publication steps.

### 7. SBOM Generation

**Workflows**: [`workflows/release.yml`](workflows/release.yml) for a release, and
[`workflows/sbom.yml`](workflows/sbom.yml) on every push to `main` and on manual dispatch
**Purpose**: Generate Software Bill of Materials for transparency and compliance

For a release, `release.yml` generates a CycloneDX and an SPDX SBOM for each tarball it publishes,
from that package's directory and production dependencies, and fails unless each names the package
and version the release plan gives that tarball. The job that installs the workspace to do it holds read access only.
A separate job, which installs nothing, attests each CycloneDX SBOM as a statement about its
tarball, and the batch release carries both files, named after the tarball, with `sbom-SHA256SUMS`.

`sbom.yml` generates the set below for every package in the workspace and validates it. It attaches
nothing to a release.

**Generated artifacts** (`sbom.yml`):
- 📄 **CycloneDX SBOM** (JSON + XML) - Industry standard format
- 📄 **SPDX SBOM** (JSON) - Linux Foundation format
- 📄 **Dependency tree** - Human-readable hierarchy
- 📄 **Checksums** (SHA-256, SHA-512) - Integrity verification

**SBOM formats**:

**CycloneDX** (`sbom-*.json`, `sbom-*.xml`):
- Includes component list, licenses, hashes, and vulnerability data
- Used by security tools and compliance systems
- Per-package and monorepo-wide SBOMs

**SPDX** (`sbom-spdx-*.json`):
- Alternative standard for SBOM
- Focuses on licensing and provenance

**Accessing SBOMs**:
```bash
# Download from latest workflow run
gh run download --name sbom-<commit-sha>

# A release's SBOMs, one CycloneDX and one SPDX document per published tarball
gh release download release-<run-id> --pattern 'sbom-*'
```

**Using SBOMs**:
- **Vulnerability scanning**: Import into tools like Grype, Trivy, Dependency-Track
- **License compliance**: Audit all transitive dependencies
- **Procurement**: Share with security teams for approval
- **Incident response**: Quickly identify if vulnerable components are used

### 8. Lockfile Enforcement

**Mechanism**: `pnpm install --frozen-lockfile` in all CI jobs
**Purpose**: Ensure reproducible builds and prevent unexpected dependency updates

**Protection provided**:
- ✅ Prevents supply chain injection via version ranges
- ✅ Ensures builds are reproducible
- ✅ Pins exact versions including transitive dependencies
- ✅ Detects manual edits to `package.json` without lockfile update

**Best practices**:
```bash
# Always update lockfile when changing dependencies
pnpm install

# Commit both package.json and pnpm-lock.yaml together
git add package.json pnpm-lock.yaml
git commit -m "deps: update dependency X"

# Never manually edit pnpm-lock.yaml
```

## Responding to Security Issues

### Critical Vulnerability Discovered

1. **Assess impact**:
   ```bash
   pnpm audit --json | jq '.advisories | to_entries[] | select(.value.severity == "critical")'
   ```

2. **Check for fixes**:
   ```bash
   pnpm audit --fix
   ```

3. **If no fix available**:
   - Find alternative package
   - Apply patch using `pnpm patch`
   - Consider vendoring if necessary
   - Document risk acceptance if unavoidable

4. **Update and test**:
   ```bash
   pnpm update <package>@latest
   pnpm test
   pnpm build
   ```

5. **Create security advisory**:
   - If vulnerability affects published package users
   - Use GitHub Security Advisories

### Malicious Package Detected

1. **Immediately revert**:
   ```bash
   git revert <commit-with-malicious-package>
   pnpm install --frozen-lockfile
   ```

2. **Audit for damage**:
   - Check for exfiltrated secrets
   - Review git history for unauthorized commits
   - Rotate credentials if compromised

3. **Report**:
   - Report to npm: security@npmjs.com
   - File issue with package maintainer
   - Document in security advisory

### License Compliance Violation

1. **Identify problematic dependency**:
   ```bash
   pnpm licenses list
   ```

2. **Options**:
   - Replace with compatible alternative
   - Request license exception from legal team
   - Contribute to make package available under compatible license

## Security Hardening Checklist

When adding new dependencies:

- [ ] Check OpenSSF Scorecard: https://securityscorecards.dev/
- [ ] Review package reputation (downloads, maintainers, age)
- [ ] Audit package.json scripts for suspicious commands
- [ ] Check for typosquatting (similar names to popular packages)
- [ ] Verify maintainer identity (npm profile, GitHub)
- [ ] Review recent issues/PRs for security concerns
- [ ] Run local audit: `pnpm audit`
- [ ] Check bundle size impact
- [ ] Ensure license compatibility

## Tools and Resources

### Scanning Tools

- **GitHub Dependency Review**: Built into pull requests
- **pnpm audit**: Built into pnpm CLI
- **CodeQL**: GitHub's semantic code analysis
- **Snyk**: Alternative vulnerability scanner (commercial)
- **Socket.dev**: Supply chain attack detection (commercial)

### SBOM Tools

- **CycloneDX**: https://cyclonedx.org/
- **SPDX**: https://spdx.dev/
- **Grype**: SBOM vulnerability scanner
- **Dependency-Track**: Continuous SBOM analysis platform

### Standards and Frameworks

- **SLSA**: Supply-chain Levels for Software Artifacts
- **SSDF**: Secure Software Development Framework (NIST)
- **OpenSSF**: Open Source Security Foundation best practices
- **OWASP Dependency-Check**: Vulnerability detection

## Monitoring and Alerts

### Automated Alerts

GitHub sends alerts for:
- Dependabot security advisories
- CodeQL findings
- Secret scanning (if enabled)

Configure notifications:
1. Go to repository **Settings** → **Notifications**
2. Enable "Dependabot alerts"
3. Enable "Code scanning alerts"

### Manual Monitoring

Regular security reviews (recommended monthly):
```bash
# Check for outdated dependencies
pnpm outdated

# Audit for vulnerabilities
pnpm audit

# Review dependency licenses
pnpm licenses list

# Check for new advisories
gh api /repos/:owner/:repo/dependabot/alerts
```

## CI Configuration

### Required Secrets

- `CODECOV_TOKEN` - For coverage reporting (optional)
- `NPM_TOKEN` - Only for the first version of a package npm has never seen; store it as an
  environment secret of the protected `npm-publish` environment, never as a repository or
  organization secret. The publish step has it in its environment only when the plan contains a
  name npm has never seen, and hands it to the one npm process that publishes that name. Every
  later version is published through npm trusted publishing, which exchanges the job's OIDC
  identity for a short-lived credential, and runs with no token at all, so a missing trusted
  publisher fails rather than falling back. A package set to disallow tokens cannot be published
  with this one. Use a granular token scoped to `@platform-sec` with a short expiry. See
  [RELEASING.md](../RELEASING.md#trusted-publishing), and
  [the repository settings](../RELEASING.md#repository-settings-this-depends-on) the release
  depends on.

Cosign, SLSA, GitHub attestations, and npm publication of an existing package use short-lived
GitHub OIDC identities rather than stored tokens or committed signing keys.

### Required Permissions

Workflows use least-privilege permissions:
- `contents: read` - Clone repository
- `security-events: write` - Upload CodeQL results
- `pull-requests: write` - Maintain the Version Packages pull request
- `contents: write` - Update that pull-request branch, push package tags, and create releases
- `id-token: write` - Publish to npm, sign artifacts, create npm provenance, and produce
  attestations
- `attestations: write` - Publish GitHub-native build and SBOM attestations

Write permissions are scoped to the jobs that need them. Repository settings must also allow GitHub
Actions to create pull requests for the Version Packages workflow.

### Act (Local CI Testing)

Test security workflows locally:
```bash
# Test dependency scanning (requires GitHub token)
act pull_request -j dependency-review

# Test security audit
act push -j security-audit

# Validate the local parts of versioning and release automation
pnpm release:check
actionlint .github/workflows/version-packages.yml .github/workflows/release.yml
zizmor .github/workflows/version-packages.yml .github/workflows/release.yml
```

Artifact transfer, GitHub API writes, OIDC signing and attestations, npm registry publication, and
the Version Packages pull request require hosted services that `act` does not reproduce. Treat those
steps as locally untestable, not as package failures. Use a GitHub release dry run for the complete
pre-publication path. See [TESTING_CI.md](TESTING_CI.md) for the exact local boundaries.

## Incident Response

If a supply chain attack is detected:

1. **Isolate**: Stop deployments immediately
2. **Assess**: Determine scope of compromise
3. **Contain**: Remove malicious code, rotate credentials
4. **Notify**: Inform users if published package affected
5. **Remediate**: Fix vulnerability, update dependencies
6. **Review**: Conduct post-mortem, improve controls

## Additional Resources

- [npm Security Best Practices](https://docs.npmjs.com/security-best-practices)
- [OpenSSF Scorecards](https://github.com/ossf/scorecard)
- [SLSA Framework](https://slsa.dev/)
- [GitHub Supply Chain Security](https://docs.github.com/en/code-security/supply-chain-security)
- [OWASP Dependency-Check](https://owasp.org/www-project-dependency-check/)

## Verifying Releases

Each publication batch has a synthetic `release-<run-id>` GitHub release. The independently
versioned package tags are `@platform-sec/<package>@<version>`; use the batch tag when downloading
assets.

### Verify with Cosign

```bash
# Download the exact signed publication artifacts
gh release download release-<run-id> \
  --pattern '*.tgz' \
  --pattern '*.sig' \
  --pattern '*.pem'

# Verify each package
for pkg in *.tgz; do
  cosign verify-blob \
    --signature "${pkg}.sig" \
    --certificate "${pkg}.pem" \
    --certificate-identity-regexp \
      '^https://github\.com/OWNER/REPO/\.github/workflows/release\.yml@refs/heads/main$' \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    "$pkg"
done
```

### Verify SLSA Provenance

A package installed from npm:

```bash
# Registry signatures, and the provenance of every installed package that has it
npm audit signatures
```

A tarball, against the repository's GitHub attestations. Name the workflow and the ref that must
have signed, exactly as the Cosign check does: without the ref, an attestation a branch's edited
copy of `release.yml` made would pass.

```bash
gh attestation verify platform-sec-sensitive-string-core-<version>.tgz \
  --repo OWNER/REPO \
  --cert-identity https://github.com/OWNER/REPO/.github/workflows/release.yml@refs/heads/main
```

Offline, against the bundle the batch release carries:

```bash
gh release download release-<run-id> --pattern '*.tgz' --pattern '*.sigstore.json'

for pkg in *.tgz; do
  gh attestation verify "$pkg" \
    --bundle "$pkg.provenance.sigstore.json" \
    --repo OWNER/REPO \
    --cert-identity https://github.com/OWNER/REPO/.github/workflows/release.yml@refs/heads/main
done
```

A tarball fetched from npm (`npm pack @platform-sec/<package>@<version>`) verifies the same way,
since it is the same bytes.

### Verify the SBOM Attestation

`release.yml` attests each tarball's CycloneDX SBOM as a statement about that tarball.

```bash
gh attestation verify platform-sec-sensitive-string-core-<version>.tgz \
  --repo OWNER/REPO \
  --cert-identity https://github.com/OWNER/REPO/.github/workflows/release.yml@refs/heads/main \
  --predicate-type https://cyclonedx.org/bom
```

The same check runs offline with `--bundle <tarball>.sbom.sigstore.json`.

### Verify Checksums

```bash
# Download exact release tarballs and their checksum manifest
gh release download release-<run-id> --pattern '*.tgz' --pattern 'SHA256SUMS'

# Verify
sha256sum -c SHA256SUMS
```

## Questions?

For security concerns, contact the maintainers or file a security advisory on GitHub.
