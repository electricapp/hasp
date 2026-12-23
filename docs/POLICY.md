# Policy File (`.hasp.yml`)

Commit a `.hasp.yml` at the repository root to configure checks per-action,
extend or replace built-in trust lists, and suppress known false positives
without disabling entire check categories. When present, the policy enables
its configured checks even without `--paranoid`.

hasp reads the `.hasp.yml` next to the repository's `.git`, or the file given
with `--policy`. Any other `.hasp.yml` between the repository root and the
workflow directory is ignored with a warning. (Outside a git checkout, it is
the nearest `.hasp.yml` at or above the directory that holds `.github`.) An unknown key or a value of the
wrong type is an error (exit code 2).

```yaml
version: 1

# ── Global defaults ──────────────────────────────────────────
pin: deny              # deny | warn | off
min-sha-age: 48h
security-action-min-sha-age: 30d
max-transitive-depth: 3  # 1-10, how deep to scan composite action dependencies

# ── Check levels ─────────────────────────────────────────────
# deny = finding is a failure, warn = printed but non-blocking, off = skip
checks:
  expression-injection: deny
  permissions: deny
  secret-exposure: deny
  privileged-triggers: deny
  github-env-writes: deny
  secrets-inherit: deny
  contains-bypass: deny
  persist-credentials: warn
  typosquatting: deny
  untrusted-sources: warn
  cross-workflow: deny
  oidc: deny
  external-artifacts: deny
  provenance:
    reachability: deny
    signatures: warn
    fresh-commit: warn
    tag-age-gap: deny
    repo-reputation: warn
    recent-repo: deny
    transitive: deny
    hidden-execution: deny
    slsa-attestation: warn

# ── OIDC trust policies to cross-check against workflows ─────
# Paths are relative to the repository root. A file that is missing or that
# hasp cannot use is reported as an `oidc` finding.
oidc:
  - provider: aws
    path: infra/iam/deploy-role-trust.json
  - provider: gcp
    path: infra/gcp/wif-provider.json

# ── Trust lists ──────────────────────────────────────────────
# mode: extend (add to built-in) or replace (use only these)
trust:
  owners:
    mode: extend
    list: [my-org]
  privileged-actions:
    mode: extend
    list: [my-org/deploy-action]
  high-impact-secrets:
    mode: extend
    list: [MY_CUSTOM_TOKEN]

# ── Per-action overrides ─────────────────────────────────────
# First match wins. Glob * matches within a segment. A pattern for a repo
# also covers the actions in its subdirectories; `*` alone covers every action.
# `checks` takes the checks that are about one action: persist-credentials,
# secret-exposure, typosquatting, untrusted-sources, and all of `provenance`.
actions:
  - match: "my-org/*"
    pin: warn
    min-sha-age: 0s
    checks:
      untrusted-sources: off
  - match: "actions/checkout"
    checks:
      persist-credentials: off

# ── Suppressions ─────────────────────────────────────────────
# Escape hatch. Suppressed findings are excluded from the report.
# check, match, reason: required. `match` is an action pattern as above; use
#   "*" for findings that are not about one action, such as permissions.
# file: a file name, or a path from the repository root if it contains a `/`.
# expires: last day (UTC) the entry applies. hasp reports expired entries.
ignore:
  - check: persist-credentials
    match: "actions/checkout"
    reason: "v4 cleans up in post-step"
  - check: expression-injection
    match: "*"
    file: ".github/workflows/label-sync.yml"
    reason: "Schedule-only trigger"
    expires: 2026-12-31
```

## Precedence

global defaults < per-action overrides (first match wins) < suppressions
(post-hoc filter). Command-line flags set a floor that the policy file cannot
go below:

- `--strict` forces `pin: deny`, for every action.
- `--min-sha-age` and `--security-action-min-sha-age` raise the global and
  per-action ages to at least the given value, and a commit younger than that
  fails the run even where `fresh-commit` is `warn` or `off`.
- `--paranoid` forces every check to `deny`. Per-action overrides cannot lower
  a check, an age, or `pin`. Suppressions that are broad are refused, and their
  findings stay in the report. Other suppressions still apply; hasp prints each
  one it used, with its reason.

A suppression is broad if it could hide every finding of its check: `match` is
`"*"` or `"*/*"`, and `file` is missing or only a wildcard, such as `"*.yml"`.

`--paranoid` does not change `pin` itself, the `trust` lists, or the `oidc`
list.

## Protecting the policy file

`.hasp.yml` is itself an attack surface — a malicious PR that modifies it
could suppress findings or weaken checks. Protect it with:

- **CODEOWNERS**: require security team review for `.hasp.yml` changes
  (`/.hasp.yml @your-org/security`)
- **Branch protection**: require PR approval before merging changes to the
  policy file
- **`--paranoid` in CI**: it overrides the policy file as described under
  Precedence. A change to `.hasp.yml` can then still add a narrow suppression
  or extend a trust list, so review it as well.
- **`--diff-base <ref>`**: hasp compares the policy with the one at `<ref>` and
  lists everything that got weaker: levels, ages, per-action overrides, trust
  lists, `oidc` entries and suppressions. If there was no policy file at
  `<ref>`, it compares with the built-in defaults. If it cannot compare, it
  warns; with `--strict` it exits with an error.
- hasp warns to stderr when the policy disables all checks, contains a broad
  suppression, or has a per-action override that is weaker than the global
  settings
