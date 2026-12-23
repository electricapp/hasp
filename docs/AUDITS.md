# What hasp Checks

## Pre-scan integrity
- **Workflow integrity check** (`src/integrity.rs`): Computes the git blob hash of each workflow file and compares it with `HEAD`; detects post-checkout tampering by prior CI steps

## Pin verification
- Every `uses:` is pinned to a full 40-char SHA (not a mutable tag/branch).
  Values are read the way the Actions runner reads them (`owner//repo@ref` and
  `owner\repo@ref` both mean `owner/repo`), in the places GitHub reads them:
  jobs, their steps, and the steps of composite actions
- The SHA actually exists in the upstream repo (catches phantom commits)
- Inline `# vX.Y.Z` or `# X.Y.Z` comments match the tag the SHA is actually from
- Mutable refs get suggested pin replacements with resolved SHAs

## Commit provenance (`--paranoid`)
- Commit is reachable from the repo's default branch (catches orphaned fork commits). When the pin's `# vX.Y.Z` comment is confirmed by the repo's own tag, a commit off the default branch is MED, not HIGH: only the repo can create that tag, so it is a release branch and not a stray fork commit
- Commit has a verified signature (catches unsigned/unattributed code)
- Policy-driven cooling-off periods for newly-pushed SHAs (`--min-sha-age 48h`)
- Stricter cooling-off periods for security / auth / deploy / publish actions (`--security-action-min-sha-age 30d`)
- Very fresh pinned commits from non-trusted publishers are flagged
- **Tag mutability detection**: retroactively-created tags on old commits flagged (tagger.date vs commit date)
- Recently-created / low-reputation action repositories are flagged
- A check GitHub could not answer (outage, rate limit, hasp's own limit of 300 API calls per run) is reported as "Could not check", at the level of the check. It never counts as a pass

## Static audit (`--paranoid`)
- `${{ }}` expression injection in `run:` blocks (CRIT) and in the `with:` of
  steps and reusable workflow calls (HIGH). Includes values passed through
  `env:` and whole objects (`toJSON(github.event)`); expressions that can only
  produce `true` or `false`, such as `contains(...)`, are not reported
- `pull_request_target` / `workflow_run` + attacker-controlled checkout detection,
  including `refs/pull/<number>/...` and `merge_commit_sha`
- Dangerous `GITHUB_ENV` / `GITHUB_PATH` writes (CRIT with injection, MED
  otherwise), in bash, PowerShell, cmd and Python syntax
- `secrets: inherit` on reusable workflow calls (exposes all secrets)
- Bypassable `contains()` checks on attacker-controlled contexts (substring
  matches only; looking a value up in a list is exact)
- `actions/checkout` without `persist-credentials: false` (token left on disk)
- Secret-to-action visibility mapping for third-party actions and `docker://`
  steps. Passing the whole `secrets` context counts as every secret
- Excessive `GITHUB_TOKEN` permissions (`contents: write`, `packages: write`,
  etc.). `attestations`, `checks`, `issues`, `pages`, `pull-requests` and
  `statuses` write access is reported (MED) only when granted at the top level
- Missing top-level `permissions: {}` block
- Unverified action sources (non-GitHub-official publishers)
- Popular-action typosquatting lookalikes (`action/checkout` vs `actions/checkout`)

Local reusable workflows and local actions are checked with the triggers and
token permissions of whatever calls them, through any number of levels. A job's
own `permissions:` decides its access, then the workflow's; with neither, hasp
assumes write access. The steps of local composite actions get the same checks as
workflow steps.

## Container images
- `docker://` step images, job containers, service containers, and the image of
  local docker actions
- Digest-pinned (`@sha256:...`) vs mutable tag detection

## Unauditable references
Each of these fails the scan:
- Remote reusable workflows (not transitively scanned)
- `uses:` values hasp cannot interpret
- Files it did not scan: symlinks that lead out of the scanned directory,
  directories more than 5 levels deep, and YAML documents after the first one in
  a file

What is scanned transitively:
- Local composite actions (transitively scanned when resolvable)
- Images that a pinned action runs (`docker://` steps and `runs.image`): reported unless pinned by digest
- Remote composite actions (transitively audited when metadata is fetchable; default depth 3, configurable via `--max-transitive-depth` or `max-transitive-depth` in `.hasp.yml`). When the depth limit is reached, scanning stops silently for that branch — no warning or error is emitted. Increase the limit if you need deeper visibility into nested dependency chains.

## Hidden execution audit (`--paranoid`)
- Action metadata `pre` / `post` hooks are flagged
- Composite actions with internal shell `run:` steps are flagged
- Nested execution inside pinned action metadata is surfaced for review

## Cross-workflow taint (`--paranoid`)
- `pull_request`-triggered workflow uploads an artifact that a privileged
  `workflow_run`-triggered workflow downloads (tj-actions / Ultralytics
  pattern) — CRIT
- `workflow_run` trigger without an explicit `workflows:` allowlist, or without
  an `if: github.event.workflow_run.conclusion == 'success'` gate, in a
  privileged workflow — HIGH. The gate has to cover every step that downloads
  upstream artifacts or checks out upstream code; a workflow with no such step
  needs it on every job. `types: [completed]` is not a gate: it also fires for
  failed runs
- Privileged `workflow_run` workflow reads
  `github.event.workflow_run.*` fields that are attacker-controlled when
  the upstream was PR-triggered — HIGH

## OIDC trust-policy linting (`--paranoid`)

Pass trust policies alongside workflows (CLI flag `--oidc-policy aws:./trust.json`
or `.hasp.yml` `oidc:` section) and hasp audits the whole handshake:

- Trust policy accepts tokens from any GitHub repository, or from repositories
  it does not name (a wildcard or an owner-wide condition) — HIGH
- Trust policy accepts pull-request tokens, whether or not a PR-triggered
  workflow declares `id-token: write` — HIGH (latent exploit)
- Trust policy accepts branches or tags that no OIDC-minting workflow runs on
  — HIGH
- Trust policy does not pin `aud` — MED
- Trust policy accepts environments it does not name, while workflows declare
  specific environments or none — MED
- Trust policy has a condition hasp cannot evaluate, or a configured file could
  not be audited — MED
- A workflow mints OIDC tokens for something other than Sigstore and no trust
  policy is configured — MED (always a warning)

hasp evaluates the conditions, including AWS `Deny` statements and the CEL
operators `==`, `!=`, `in`, `&&`, `||`, `!` and `startsWith`, against sample
tokens.

Supports AWS IAM trust policies, GCP Workload Identity Federation, and
Azure federated credentials.

## Cross-repo external artifacts (`--paranoid`)
- `run:` blocks invoking `curl` / `wget` / `gh release download` /
  `pip install <url>` / `npm install <url>` / `go install` / `cargo
  install --git` against unpinned third-party artifacts
- Severity calibrates to context: CRIT for privileged + PR-triggered,
  HIGH for privileged-or-PR, MED otherwise
- GitHub URLs that select content by full commit SHA are exempt (equivalent
  provenance to `uses:@<sha>`)
- A download is also exempt when the next command that uses the file checks it by
  name (`echo "<sum>  file" | sha256sum --check`, `file.sha256`, `gpg --verify`,
  `cosign verify-blob`) and a failed check stops the script. If hasp cannot tell
  which file is checked, as with `sha256sum -c checksums.txt`, it reports the
  download
- Requests to localhost, and ones that only send data or discard the response,
  are not downloads

## SLSA attestation verification (`--paranoid`)

For every pinned `uses:` SHA that has a GitHub attestation, hasp runs
full cryptographic verification:

```
Statement (the pinned commit, the builder)
  │ signed by the key in the
  ▼
Leaf cert (names the workflow; valid for ten minutes)
  │ issued by, at the time of signing        time of signing proven by
  ▼                                          a Rekor entry or an RFC 3161
Fulcio CAs, up to a root in data/trust/      timestamp, checked against
                                             keys in data/trust/
```

Findings (CRIT unless otherwise):
- **SignatureInvalid** — the signature does not match the payload and the cert's
  key (strongest tampering signal)
- **ChainInvalid** — the cert names a known CA that did not issue it
- **UntrustedIssuer** — HIGH; the cert names a CA hasp doesn't know
- **SigningTime** — HIGH; nothing proves that the signature was made while the
  cert was valid, or it demonstrably was not
- **SubjectMismatch** — attestation's `subject.digest.sha1` does not
  bind to the pinned SHA
- **IdentityMismatch** — HIGH; the signing cert does not name a GitHub
  Actions workflow of the action's own repository
- **UntrustedBuilder** — HIGH; builder.id is neither a GitHub Actions runner
  nor the workflow in the signing cert
- **UnknownPredicate** — MED; predicateType is not SLSA v0.1, v0.2 or v1
- **Missing** — MED (warn); no SLSA attestation exists for this SHA. If GitHub's
  own release attestation does, the finding says whether hasp could verify it
