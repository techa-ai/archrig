# Supply chain security

This document describes how ArchRig packages are built, signed and verified.

## What is signed

Every published release includes cryptographic attestations for:

1. **Package tarball** (`archrig-x.y.z.tgz`) - The npm package as published
2. **SBOM** (`archrig-sbom.cdx.json`) - Software Bill of Materials in CycloneDX format listing all dependencies

Both files are signed with SLSA build provenance attestations using Sigstore. The signatures prove what source commit produced each artifact, on what platform, and that the build ran on GitHub hosted infrastructure.

## How to verify

Attestations exist for releases built by this workflow (v0.5.0 and later). Earlier releases were packed by hand and have no attestation.

### Verify GitHub attestations

After downloading a release tarball from GitHub or npm:

```bash
gh attestation verify archrig-x.y.z.tgz --repo techa-ai/archrig
```

This checks the Sigstore signature and confirms the artifact was built from the stated commit in the techa-ai/archrig repository.

### Verify npm provenance

ArchRig is not on npm yet; this applies once it is published there. For packages installed from npm:

```bash
npm audit signatures
```

This validates the npm provenance statement attached to the published package.

## Reproducible builds

To reproduce a release build:

1. Clone the repository: `git clone https://github.com/techa-ai/archrig.git`
2. Check out the release tag, for example `git checkout v0.5.0`
3. Install dependencies: `npm ci`
4. Build: `npm run build`
5. Run tests: `npm test`
6. Create package: `cd packages/core && npm pack`

The resulting tarball should match the published artifact (hashes may differ due to timestamp metadata, but the dist/ contents will match).

## SLSA level

ArchRig builds achieve **SLSA Build Level 2**.

This means:

- Builds run on dedicated GitHub hosted infrastructure (not individual workstations)
- Provenance is generated automatically and tied to that infrastructure
- Provenance is cryptographically signed using Sigstore
- Signing keys are protected from build steps
- Downstream users can verify provenance authenticity

ArchRig does not achieve Build L3 because:

- Standard GitHub Actions runners do not provide the isolation guarantees required for L3 (preventing all cross-run influence within a project)
- Build steps have access to environment variables that could influence signing (though GitHub manages the actual signing keys)

## What is not done

The following supply chain practices are not currently implemented:

- **Signed commits**: Git commits are not GPG signed
- **Multi-party approval**: Releases are created by a single maintainer
- **Deterministic builds**: Exact byte-for-byte reproducibility is not guaranteed due to timestamps
- **Vulnerability disclosure SLA**: No guaranteed response time for security reports
- **Formal security audit**: No third party penetration test or code audit has been performed
- **Air-gapped signing**: Release signing happens on GitHub infrastructure with network access

## Automated scanning

The repository runs:

- **CodeQL** (JavaScript/TypeScript, security-extended queries) on every push and pull request
- **OpenSSF Scorecard** weekly to assess supply chain practices
- **Dependabot** weekly for npm and GitHub Actions updates
- **Dependency Review** on every pull request to catch known vulnerabilities
- **npm audit** in CI on every build

Results appear in the Security tab of the GitHub repository.

## Action pinning

All GitHub Actions are pinned to full commit SHAs to prevent tag hijacking. Each action reference includes a version comment showing what tag the SHA corresponds to.

## Questions

For supply chain questions or to report a problem, email security@archrig.com.
