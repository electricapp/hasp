# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| latest  | Yes       |

Only the latest release receives security updates.

## Reporting a Vulnerability

**Do not open a public issue for security vulnerabilities.**

Please report vulnerabilities through
[GitHub Security Advisories](https://github.com/electricapp/hasp/security/advisories/new).

### What to include

- Description of the vulnerability
- Steps to reproduce
- Impact assessment
- Suggested fix (if any)

### Response timeline

- **Acknowledgment**: Within 48 hours
- **Initial assessment**: Within 1 week
- **Fix or mitigation**: Depends on severity, but critical issues will be
  prioritized

### Scope

The following are in scope:

- Bypass of sandbox confinement (Landlock, seccomp, network egress)
- Token or secret exfiltration from the subprocess architecture
- YAML parsing bugs that could lead to code execution
- TLS/certificate pinning bypass in `--self-check` or API calls
- Supply chain issues in dependencies

The following are out of scope:

- Issues that require `--allow-unsandboxed` (this flag explicitly disables
  protections)
- Denial of service via crafted YAML (hasp processes local files only)

## Verification

See [TRUST.md](TRUST.md) for binary verification, Sigstore signatures, SLSA
provenance, and reproducible build instructions.

## Known limitations

These are shipped gaps -- hasp documents them so users can calibrate trust,
not silently accept less than the surface-level feature name suggests.

### SLSA attestation check (`provenance.slsa-attestation`)

What hasp does today:

- Looks up GitHub attestations by the pinned commit (`sha1:<commit>`)
- Decodes the DSSE envelope's base64 payload
- Parses the in-toto Statement and validates `predicateType` is a SLSA
  provenance version (v0.1, v0.2 or v1)
- Confirms a subject digest binds to the pinned SHA
- Checks that `builder.id` is a GitHub-hosted runner or the workflow named in
  the signing cert
- Requires the signing cert to name a workflow of the action's own repository
  (SubjectAlternativeName URI), issued on the word of GitHub Actions (Fulcio's
  OIDC issuer extension). A cert without either is a mismatch, not a pass

- Verifies the DSSE signature with the key in the signing cert. A changed payload
  is a CRIT finding
- Verifies the cert's chain to a bundled root: Sigstore's public instance, or
  GitHub's own for private repositories. A cert that claims a known CA which did
  not issue it is a CRIT finding
- Requires proof that the signature was made while the cert was valid. These
  certs live for ten minutes, so without it a leaked old key would be as good as
  a current one. Either a Rekor log entry that is signed by the log and names
  this payload, signature and cert will do, or an RFC 3161 timestamp from
  Sigstore or GitHub

For repositories with immutable releases, GitHub itself attests which commit a
release tag is. Most lookups by commit return that, because build provenance
usually names the built files instead. hasp verifies these too, and says so in
the finding. They are still not build provenance, so the finding remains "No SLSA
attestation".

What's still out of scope:

- **Log inclusion.** hasp checks the log's signed promise to include an entry, not
  the proof that it did. It also does not check that a cert was submitted to a
  certificate transparency log. `gh attestation verify` checks both.
- **Attestations behind a link.** For some releases GitHub's API returns only a
  link to a storage service, which the sandbox does not let hasp reach. They are
  reported as "Could not check".
- **Rotation.** The certs in `data/trust/` are those of 2026-12-23. Sigstore's are
  valid into 2031. GitHub replaces its timestamp cert about twice a year; release
  attestations made with one that hasp doesn't know are reported as such. To
  refresh the files, take the certs from `gh attestation trusted-root`.
- **Other Fulcio instances.** An organization's own Fulcio shows up as an unknown
  CA. There is no way to add one in `.hasp.yml`.

### Commit dates (`--min-sha-age`)

The age of a commit is taken from the later of its author and committer dates.
Whoever creates a commit can set both to anything, and GitHub's API does not say
when a commit was pushed. The age checks catch new releases of honest projects
and careless attackers, not someone who backdates a commit.

### Sandboxed `hasp diff` sandbox assertion

`hasp diff` spawns two `hasp --internal-scan` subprocesses, each of
which applies Landlock / seccomp / BPF on supported kernels. The
integration tests assert the delta output is correct but do **not**
assert the sandbox itself was applied (that would need Linux-specific
procfs introspection or a sandbox-bypass canary).

A sandbox-escape bug could silently revert `hasp diff` to the inline
behavior it had before commit `854e805`. Users relying on `hasp diff`
for hardened scans should run with `--paranoid` + `--no-allow-unsandboxed`
and check `hasp: warning: os-level sandbox unavailable` is absent from
stderr.
