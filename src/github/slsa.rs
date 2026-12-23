//! SLSA build-provenance attestation parsing and verification.
//!
//! GitHub's `/repos/{owner}/{repo}/attestations/{sha}` endpoint returns a JSON
//! envelope of the shape:
//!
//! ```json
//! {
//!   "attestations": [{
//!     "bundle": {
//!       "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
//!       "verificationMaterial": { ... },
//!       "dsseEnvelope": {
//!         "payloadType": "application/vnd.in-toto+json",
//!         "payload": "<base64 in-toto statement>",
//!         "signatures": [{"keyid": "", "sig": "<base64>"}]
//!       }
//!     },
//!     "repository_id": 12345
//!   }]
//! }
//! ```
//!
//! The in-toto statement (after base64-decoding `dsseEnvelope.payload`) has
//! shape:
//!
//! ```json
//! {
//!   "_type": "https://in-toto.io/Statement/v1",
//!   "subject": [{"name": "...", "digest": {"sha1": "<40 hex>"}}],
//!   "predicateType": "https://slsa.dev/provenance/v1",
//!   "predicate": {
//!     "buildDefinition": {
//!       "buildType": "...",
//!       "externalParameters": {
//!         "workflow": {"ref": "refs/tags/v1.2.3", "repository": "...", "path": "..."}
//!       }
//!     },
//!     "runDetails": { "builder": { "id": "https://github.com/actions/runner/..." }}
//!   }
//! }
//! ```
//!
//! SLSA v0.1 and v0.2 predicates put the builder at `predicate.builder.id`
//! instead.
//!
//! For a repository with immutable releases, the same endpoint returns a
//! *release* attestation: GitHub's own signed statement that a tag is a commit.
//! It is verified too, but it is not build provenance and never counts as such.

use super::json::parse_json_doc;
use super::signing_time::NoTime;
use super::sigstore::{self, Bundle, Problem};
use super::trust::{self, Authority};
use crate::error::{Context, Result};
use yaml_rust2::Yaml;

const RELEASE_PREDICATE_PREFIX: &str = "https://in-toto.io/attestation/release/";
/// The identity GitHub signs release attestations with.
const RELEASE_SIGNER: &str = "https://dotcom.releases.github.com";

/// Known-good GitHub Actions builder prefixes. Provenance can also name the
/// workflow that ran as its builder; see `is_trusted_builder`.
const TRUSTED_BUILDER_PREFIXES: &[&str] =
    &["https://github.com/actions/", "https://actions.github.io/"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AttestationVerdict {
    /// The subject is the pinned SHA, the builder is trusted, and a workflow of
    /// this repository signed it, with a certificate from a trusted Fulcio that
    /// was provably valid at that time.
    Verified,
    /// No attestation was present for this SHA.
    Missing,
    /// Attestation exists but subject's sha1 digest mismatches the pinned SHA.
    SubjectMismatch {
        expected: String,
        observed: Vec<String>,
    },
    /// Attestation exists and structurally binds the subject/builder, but it
    /// carries NO verifiable cryptographic material (no cert or signature, or
    /// an unsupported key type). It is therefore unsigned and MUST NOT be
    /// treated as verified — an attacker could otherwise publish an unsigned
    /// attestation with an arbitrary subject SHA and a trusted builder id.
    Unsigned { reason: String },
    /// The DSSE signature and Fulcio chain verify, but the leaf cert does not
    /// name a GitHub Actions workflow of the action's own `owner/repo`. A valid
    /// Fulcio leaf is easy to get: any other repository's workflow has one, and
    /// so does anyone who signs in with an email address.
    IdentityMismatch {
        reason: String,
        expected_repo: String,
    },
    /// GitHub attests that this commit is an immutable release. Not SLSA.
    /// `unverified` says what kept hasp from checking that it was GitHub.
    ReleaseOnly {
        tag: Option<String>,
        unverified: Option<String>,
    },
    /// GitHub listed an attestation but left out its contents.
    NotIncluded,
    /// Attestation exists but the builder identity is not one we trust.
    UntrustedBuilder { builder_id: String },
    /// Attestation exists but the predicateType isn't SLSA v0.2 or v1.
    UnknownPredicate { predicate_type: String },
    /// The certificate names an issuer that hasp has no certificate for.
    UntrustedIssuer {
        issuer_cn: String,
        subject_uri: Option<String>,
    },
    /// The signature does not match the payload and the certificate's key. This
    /// is the strongest tampering signal.
    SignatureInvalid { reason: String },
    /// The certificate names a trusted CA as its issuer, but that CA did not
    /// issue it, or not for signing.
    ChainInvalid { reason: String },
    /// Everything checks out except that the signature cannot be shown to have
    /// been made while the certificate was valid.
    SigningTime { reason: String },
    /// We couldn't parse the attestation bundle. Carries the parse error.
    MalformedAttestation(String),
}

/// Whose signatures count.
#[derive(Clone, Copy)]
struct Trust<'a> {
    sigstore: &'a Authority,
    github: &'a Authority,
}

/// Parse the JSON response body from GitHub's attestations endpoint and verify
/// against an expected SHA.  Returns `Missing` if the envelope has no
/// attestations, `Verified`/`*Mismatch`/`*Builder` on a bundle.
pub(crate) fn verify_attestation_response(
    body: &str,
    expected_sha: &str,
    owner: &str,
    repo: &str,
) -> Result<AttestationVerdict> {
    let trust = Trust {
        sigstore: trust::sigstore(),
        github: trust::github(),
    };
    verify_against(trust, body, expected_sha, owner, repo)
}

fn verify_against(
    trust: Trust<'_>,
    body: &str,
    expected_sha: &str,
    owner: &str,
    repo: &str,
) -> Result<AttestationVerdict> {
    let doc = parse_json_doc(body).context("GitHub's attestation listing is not valid JSON")?;
    let map = doc
        .as_hash()
        .context("GitHub's attestation listing is not a JSON object")?;

    let attestations = map
        .get(&Yaml::String("attestations".to_string()))
        .and_then(Yaml::as_vec);

    let Some(attestations) = attestations else {
        return Ok(AttestationVerdict::Missing);
    };
    if attestations.is_empty() {
        return Ok(AttestationVerdict::Missing);
    }

    // Verified always wins. Otherwise we report the strongest negative signal
    // across all attestations: a SubjectMismatch (tampered binding) outranks an
    // UntrustedBuilder, which outranks an UnknownPredicate, which outranks a
    // MalformedAttestation. A release attestation is no problem at all, so it
    // only shows when there is nothing else to say.
    let mut best_negative: Option<AttestationVerdict> = None;
    for attestation in attestations {
        match verify_single_attestation(trust, attestation, expected_sha, owner, repo) {
            Ok(verdict @ AttestationVerdict::Verified) => {
                return Ok(verdict);
            }
            Ok(other) => {
                if verdict_rank(&other) > best_negative.as_ref().map_or(0, verdict_rank) {
                    best_negative = Some(other);
                }
            }
            Err(e) => {
                let v = AttestationVerdict::MalformedAttestation(e.to_string());
                if verdict_rank(&v) > best_negative.as_ref().map_or(0, verdict_rank) {
                    best_negative = Some(v);
                }
            }
        }
    }

    Ok(best_negative.unwrap_or(AttestationVerdict::Missing))
}

const fn verdict_rank(v: &AttestationVerdict) -> u8 {
    match v {
        AttestationVerdict::SignatureInvalid { .. } => 12,
        AttestationVerdict::ChainInvalid { .. } => 11,
        AttestationVerdict::IdentityMismatch { .. } => 10,
        AttestationVerdict::SubjectMismatch { .. } => 9,
        AttestationVerdict::SigningTime { .. } => 8,
        AttestationVerdict::UntrustedIssuer { .. } => 7,
        AttestationVerdict::Unsigned { .. } => 6,
        AttestationVerdict::UntrustedBuilder { .. } => 5,
        AttestationVerdict::UnknownPredicate { .. } => 4,
        AttestationVerdict::MalformedAttestation(_) => 3,
        AttestationVerdict::NotIncluded => 2,
        AttestationVerdict::ReleaseOnly { .. } => 1,
        AttestationVerdict::Verified | AttestationVerdict::Missing => 0,
    }
}

fn verify_single_attestation(
    trust: Trust<'_>,
    attestation: &Yaml,
    expected_sha: &str,
    owner: &str,
    repo: &str,
) -> Result<AttestationVerdict> {
    let bundle = &attestation["bundle"];
    if bundle.as_hash().is_none() && attestation["bundle_url"].as_str().is_some() {
        return Ok(AttestationVerdict::NotIncluded);
    }
    let payload = sigstore::payload(bundle).context("bundle has no readable payload")?;
    let statement = std::str::from_utf8(&payload).context("the statement is not UTF-8")?;
    let statement = parse_json_doc(statement).context("the statement is not valid JSON")?;
    let statement_map = statement
        .as_hash()
        .context("in-toto statement was not a JSON object")?;

    let predicate_type = field(statement_map, "predicateType")
        .and_then(Yaml::as_str)
        .unwrap_or("");
    let is_release = predicate_type.starts_with(RELEASE_PREDICATE_PREFIX);
    if !is_release && !is_slsa_provenance_predicate(predicate_type) {
        return Ok(AttestationVerdict::UnknownPredicate {
            predicate_type: predicate_type.to_string(),
        });
    }

    if let Some(mismatch) = check_subject_binding(statement_map, expected_sha) {
        return Ok(mismatch);
    }
    let bundle = Bundle::parse(bundle);
    if is_release {
        return Ok(verify_release(
            trust.github,
            bundle,
            statement_map,
            owner,
            repo,
        ));
    }

    let builder_id = extract_builder_id(statement_map);
    let signer = bundle
        .as_ref()
        .ok()
        .and_then(|b| b.leaf.subject_uri.as_deref());
    if !is_trusted_builder(&builder_id, signer) {
        return Ok(AttestationVerdict::UntrustedBuilder { builder_id });
    }
    // Missing crypto material is not a pass: the attestation proves nothing.
    let bundle = match bundle {
        Ok(bundle) => bundle,
        Err(reason) => {
            return Ok(AttestationVerdict::Unsigned {
                reason: reason.to_string(),
            });
        }
    };
    // Public repositories use Sigstore's Fulcio, private ones GitHub's.
    let Some(authority) = [trust.sigstore, trust.github]
        .into_iter()
        .find(|authority| authority.is_named_by(&bundle.leaf))
    else {
        return Ok(AttestationVerdict::UntrustedIssuer {
            issuer_cn: bundle.leaf.issuer_name(),
            subject_uri: bundle.leaf.subject_uri,
        });
    };
    if let Err(problem) = bundle.verify(authority) {
        return Ok(problem.into());
    }
    Ok(match check_identity(&bundle, owner, repo) {
        Ok(()) => AttestationVerdict::Verified,
        Err(reason) => AttestationVerdict::IdentityMismatch {
            reason,
            expected_repo: format!("{owner}/{repo}"),
        },
    })
}

impl From<Problem> for AttestationVerdict {
    fn from(problem: Problem) -> Self {
        match problem {
            Problem::BadSignature => Self::SignatureInvalid {
                reason: "it was not made by the key in the bundle's certificate".to_string(),
            },
            Problem::BadCertificate => Self::ChainInvalid {
                reason: "the CA that the certificate names as its issuer did not issue it for \
                         signing attestations"
                    .to_string(),
            },
            Problem::NoTime(NoTime::Outside) => Self::SigningTime {
                reason: "it was signed at a time when its certificate was not valid".to_string(),
            },
            Problem::NoTime(NoTime::Unproven) => Self::SigningTime {
                reason: "it has no transparency log entry or timestamp that hasp can verify, so \
                         it may have been signed long after its certificate expired"
                    .to_string(),
            },
        }
    }
}

/// Check that a release attestation comes from GitHub and is about this
/// repository. Its subject has been checked already.
fn verify_release(
    github: &Authority,
    bundle: std::result::Result<Bundle, &'static str>,
    statement: &yaml_rust2::yaml::Hash,
    owner: &str,
    repo: &str,
) -> AttestationVerdict {
    let text = |key| path(statement, &["predicate", key]).and_then(Yaml::as_str);
    let release = |unverified: Option<String>| AttestationVerdict::ReleaseOnly {
        tag: text("tag").map(str::to_string),
        unverified,
    };
    let bundle = match bundle {
        Ok(bundle) => bundle,
        Err(reason) => return release(Some(reason.to_string())),
    };
    if !github.is_named_by(&bundle.leaf) {
        return release(Some(format!(
            "it was signed under `{}`, which this version of hasp does not know",
            bundle.leaf.issuer_name()
        )));
    }
    match bundle.verify(github) {
        Ok(()) => {}
        // GitHub changes its timestamp certificate about twice a year.
        Err(Problem::NoTime(NoTime::Unproven)) => {
            return release(Some(
                "this version of hasp does not know who timestamped it".to_string(),
            ));
        }
        Err(problem) => return problem.into(),
    }
    if bundle.leaf.subject_uri.as_deref() != Some(RELEASE_SIGNER) {
        return AttestationVerdict::IdentityMismatch {
            reason: "it claims to describe a GitHub release, but it is not GitHub's release \
                     service that signed it"
                .to_string(),
            expected_repo: format!("{owner}/{repo}"),
        };
    }
    // Not an alarm: a repository can have been renamed since.
    let named = text("repository").unwrap_or("no repository");
    if !named.eq_ignore_ascii_case(&format!("{owner}/{repo}")) {
        return release(Some(format!("it names `{named}`")));
    }
    release(None)
}

/// Require the signing cert to name a GitHub Actions workflow of `owner/repo`.
/// Anything missing or unreadable is a mismatch, with the reason as the error.
fn check_identity(bundle: &Bundle, owner: &str, repo: &str) -> std::result::Result<(), String> {
    let Some(uri) = bundle.leaf.subject_uri.as_deref() else {
        return Err("its certificate names no workflow (it has no URI identity)".to_string());
    };
    if !bundle.is_from_github_actions() {
        return Err(format!(
            "its certificate for `{uri}` was issued on the word of `{}`, not GitHub Actions",
            bundle
                .leaf
                .oidc_issuer
                .as_deref()
                .unwrap_or("an unnamed issuer")
        ));
    }
    if !san_uri_matches_repo(uri, owner, repo) {
        return Err(format!(
            "its certificate names the workflow `{uri}`, which does not belong to `{owner}/{repo}`"
        ));
    }
    Ok(())
}

fn field<'a>(map: &'a yaml_rust2::yaml::Hash, key: &str) -> Option<&'a Yaml> {
    map.get(&Yaml::String(key.to_string()))
}

/// Follow nested object keys.
fn path<'a>(map: &'a yaml_rust2::yaml::Hash, keys: &[&str]) -> Option<&'a Yaml> {
    let (last, parents) = keys.split_last()?;
    let map = parents
        .iter()
        .try_fold(map, |map, key| field(map, key).and_then(Yaml::as_hash))?;
    field(map, last)
}

/// True when a Fulcio leaf's SAN URI belongs to `owner/repo`. GitHub Actions
/// OIDC identities look like
/// `https://github.com/<owner>/<repo>/.github/workflows/<file>@<ref>`, so the
/// repo is the first two path segments. A non-`github.com` URI never matches.
fn san_uri_matches_repo(subject_uri: &str, owner: &str, repo: &str) -> bool {
    let Some(rest) = subject_uri.strip_prefix("https://github.com/") else {
        return false;
    };
    let mut segs = rest.split('/');
    match (segs.next(), segs.next()) {
        (Some(o), Some(r)) => o.eq_ignore_ascii_case(owner) && r.eq_ignore_ascii_case(repo),
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpectedHash {
    Sha1,
    Sha256,
    Other,
}

/// Return `Some(SubjectMismatch)` if no subject's sha1/gitCommit/sha256 digest
/// matches `expected_sha`. Returns `None` on a successful binding.
fn check_subject_binding(
    statement_map: &yaml_rust2::yaml::Hash,
    expected_sha: &str,
) -> Option<AttestationVerdict> {
    let subjects = statement_map
        .get(&Yaml::String("subject".to_string()))
        .and_then(Yaml::as_vec)
        .cloned()
        .unwrap_or_default();
    let mut observed = Vec::new();
    let mut bound = false;
    // A 40-hex expected_sha is a git commit SHA; accept only digest types that
    // legitimately key git commit hashes (sha1 / gitCommit). A 64-hex value
    // means the caller is binding a SHA-256 (artifact or commit). Cross-type
    // matches (e.g., binding a sha1 expectation against a sha256-keyed digest)
    // would otherwise pass on accidentally-equal hex prefixes.
    let expected_kind = if expected_sha.len() == 40 {
        ExpectedHash::Sha1
    } else if expected_sha.len() == 64 {
        ExpectedHash::Sha256
    } else {
        ExpectedHash::Other
    };
    for subj in &subjects {
        let Some(digest) = subj
            .as_hash()
            .and_then(|m| m.get(&Yaml::String("digest".to_string())))
            .and_then(Yaml::as_hash)
        else {
            continue;
        };
        for key in ["sha1", "gitCommit", "sha256"] {
            if let Some(value) = digest
                .get(&Yaml::String(key.to_string()))
                .and_then(Yaml::as_str)
            {
                observed.push(format!("{key}:{value}"));
                // sha1 expectations bind only via sha1/gitCommit; sha256 only
                // via sha256. Other lengths never match.
                let key_compatible = matches!(
                    (expected_kind, key),
                    (ExpectedHash::Sha1, "sha1" | "gitCommit") | (ExpectedHash::Sha256, "sha256")
                );
                if key_compatible && value.eq_ignore_ascii_case(expected_sha) {
                    bound = true;
                }
            }
        }
    }
    if bound {
        None
    } else {
        Some(AttestationVerdict::SubjectMismatch {
            expected: expected_sha.to_string(),
            observed,
        })
    }
}

fn extract_builder_id(statement_map: &yaml_rust2::yaml::Hash) -> String {
    path(statement_map, &["predicate", "runDetails", "builder", "id"])
        .or_else(|| path(statement_map, &["predicate", "builder", "id"]))
        .and_then(Yaml::as_str)
        .unwrap_or("")
        .to_string()
}

fn is_slsa_provenance_predicate(predicate_type: &str) -> bool {
    matches!(
        predicate_type,
        "https://slsa.dev/provenance/v1"
            | "https://slsa.dev/provenance/v0.2"
            | "https://slsa.dev/provenance/v0.1"
    )
}

/// A GitHub runner, or the very workflow the signing cert was issued to. The
/// second is not taken on the attestation's word: the cert is verified, and has
/// to belong to the action's repository, before anything counts as `Verified`.
fn is_trusted_builder(id: &str, signer: Option<&str>) -> bool {
    TRUSTED_BUILDER_PREFIXES
        .iter()
        .any(|prefix| id.starts_with(prefix))
        || signer == Some(id)
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::testing::attest::{Attestation, Issuer};
    use super::super::testing::certs::{oidc_issuer, oidc_issuer_v1, san_email, san_uri};
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};

    fn envelope_around(statement_json: &str) -> String {
        let payload = STANDARD.encode(statement_json);
        format!(
            r#"{{
              "attestations": [{{
                "bundle": {{
                  "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
                  "dsseEnvelope": {{
                    "payloadType": "application/vnd.in-toto+json",
                    "payload": "{payload}",
                    "signatures": [{{"keyid": "", "sig": "AAAA"}}]
                  }}
                }},
                "repository_id": 1
              }}]
            }}"#
        )
    }

    #[test]
    fn verifies_valid_slsa_v1_attestation() {
        let stmt = r#"{
          "_type": "https://in-toto.io/Statement/v1",
          "subject": [{"name": "git", "digest": {"sha1": "abcdef0000000000000000000000000000000000"}}],
          "predicateType": "https://slsa.dev/provenance/v1",
          "predicate": {
            "buildDefinition": {
              "buildType": "https://actions.github.io/buildtypes/workflow/v1",
              "externalParameters": {
                "workflow": {"ref": "refs/tags/v4.2.2", "repository": "...", "path": "..."}
              }
            },
            "runDetails": {
              "builder": {"id": "https://github.com/actions/runner/buildx-v4.2.2"}
            }
          }
        }"#;
        let body = envelope_around(stmt);
        let verdict = verify_attestation_response(
            &body,
            "abcdef0000000000000000000000000000000000",
            "a",
            "b",
        )
        .unwrap();
        // This synthetic bundle has a dsseEnvelope but NO verificationMaterial /
        // certificate, so there is nothing to cryptographically verify. It must
        // be reported as Unsigned — NOT Verified. Trusting an unsigned
        // attestation (the pre-fix behavior) let an attacker bind an arbitrary
        // subject SHA to a trusted builder id with zero proof.
        assert!(
            matches!(verdict, AttestationVerdict::Unsigned { .. }),
            "unsigned bundle must not be Verified, got {verdict:?}"
        );
    }

    #[test]
    fn flags_subject_mismatch() {
        let stmt = r#"{
          "_type": "https://in-toto.io/Statement/v1",
          "subject": [{"name": "git", "digest": {"sha1": "abcdef0000000000000000000000000000000000"}}],
          "predicateType": "https://slsa.dev/provenance/v1",
          "predicate": {"runDetails": {"builder": {"id": "https://github.com/actions/runner/x"}}}
        }"#;
        let body = envelope_around(stmt);
        let verdict = verify_attestation_response(
            &body,
            "1111111111111111111111111111111111111111",
            "a",
            "b",
        )
        .unwrap();
        assert!(matches!(
            verdict,
            AttestationVerdict::SubjectMismatch { .. }
        ));
    }

    #[test]
    fn flags_untrusted_builder() {
        let stmt = r#"{
          "_type": "https://in-toto.io/Statement/v1",
          "subject": [{"name": "git", "digest": {"sha1": "abcdef0000000000000000000000000000000000"}}],
          "predicateType": "https://slsa.dev/provenance/v1",
          "predicate": {"runDetails": {"builder": {"id": "https://evil.example.com/builder"}}}
        }"#;
        let body = envelope_around(stmt);
        let verdict = verify_attestation_response(
            &body,
            "abcdef0000000000000000000000000000000000",
            "a",
            "b",
        )
        .unwrap();
        assert!(matches!(
            verdict,
            AttestationVerdict::UntrustedBuilder { .. }
        ));
    }

    #[test]
    fn reports_missing_when_envelope_empty() {
        let body = "{\"attestations\": []}";
        let verdict =
            verify_attestation_response(body, "abcdef0000000000000000000000000000000000", "a", "b")
                .unwrap();
        assert!(matches!(verdict, AttestationVerdict::Missing));
    }

    #[test]
    fn reports_missing_when_no_attestations_key() {
        let body = "{}";
        let verdict =
            verify_attestation_response(body, "abcdef0000000000000000000000000000000000", "a", "b")
                .unwrap();
        assert!(matches!(verdict, AttestationVerdict::Missing));
    }

    const SHA: &str = "abcdef0000000000000000000000000000000000";
    const WORKFLOW: &str = "https://github.com/a/b/.github/workflows/x.yml@refs/heads/main";
    const GITHUB: &str = "https://token.actions.githubusercontent.com";
    const RUNNER: &str = "https://github.com/actions/runner/github-hosted";

    fn verify(issuer: &Issuer, attestation: &Attestation) -> AttestationVerdict {
        let nobody = Authority::new(Vec::new(), Vec::new(), Vec::new());
        let trust = Trust {
            sigstore: &issuer.authority(),
            github: &nobody,
        };
        verify_against(trust, &attestation.listing(), SHA, "a", "b").unwrap()
    }

    fn statement(version: &str, predicate: &str) -> String {
        format!(
            r#"{{"_type": "https://in-toto.io/Statement/v1",
                "subject": [{{"name": "git", "digest": {{"sha1": "{SHA}"}}}}],
                "predicateType": "https://slsa.dev/provenance/{version}",
                "predicate": {predicate}}}"#
        )
    }

    fn v1(builder: &str) -> String {
        let run = format!(r#"{{"runDetails": {{"builder": {{"id": "{builder}"}}}}}}"#);
        statement("v1", &run)
    }

    #[test]
    fn a_workflow_of_the_repository_can_vouch_for_a_commit() {
        let ca = Issuer::new();
        for extensions in [
            [san_uri(WORKFLOW), oidc_issuer(GITHUB)],
            [san_uri(WORKFLOW), oidc_issuer_v1(GITHUB)],
            [
                san_uri(WORKFLOW),
                oidc_issuer(&format!("{GITHUB}/some-enterprise")),
            ],
        ] {
            let verdict = verify(&ca, &ca.attest(&v1(RUNNER), &extensions));
            assert_eq!(verdict, AttestationVerdict::Verified);
        }
    }

    #[test]
    fn any_other_identity_cannot() {
        let ca = Issuer::new();
        let other = "https://github.com/evil/x/.github/workflows/x.yml@refs/heads/main";
        for (extensions, reason) in [
            (
                vec![san_uri(other), oidc_issuer(GITHUB)],
                "does not belong to",
            ),
            (
                vec![
                    san_email("me@example.com"),
                    oidc_issuer("https://accounts.google.com"),
                ],
                "names no workflow",
            ),
            (vec![oidc_issuer(GITHUB)], "names no workflow"),
            (vec![san_uri(WORKFLOW)], "an unnamed issuer"),
            (
                vec![
                    san_uri(WORKFLOW),
                    oidc_issuer("https://accounts.google.com"),
                ],
                "accounts.google.com",
            ),
            (
                vec![
                    san_uri(WORKFLOW),
                    oidc_issuer(&format!("{GITHUB}.evil.example")),
                ],
                "evil.example",
            ),
        ] {
            let verdict = verify(&ca, &ca.attest(&v1(RUNNER), &extensions));
            let AttestationVerdict::IdentityMismatch { reason: got, .. } = &verdict else {
                panic!("{reason}: got {verdict:?}");
            };
            assert!(got.contains(reason), "{got}");
        }
    }

    #[test]
    fn reads_the_builder_of_every_supported_version() {
        let ca = Issuer::new();
        let extensions = [san_uri(WORKFLOW), oidc_issuer(GITHUB)];
        let v02 =
            |builder: &str| statement("v0.2", &format!(r#"{{"builder": {{"id": "{builder}"}}}}"#));
        for (statement, trusted) in [
            (v02(RUNNER), true),
            (v02("https://evil.example"), false),
            // The builder may also be the workflow itself, but only the one the
            // certificate was issued to.
            (v1(WORKFLOW), true),
            (v1(&WORKFLOW.replace("x.yml", "y.yml")), false),
        ] {
            let verdict = verify(&ca, &ca.attest(&statement, &extensions));
            assert_eq!(
                matches!(verdict, AttestationVerdict::Verified),
                trusted,
                "{verdict:?}"
            );
        }
    }

    #[test]
    fn statements_may_escape_non_ascii_text() {
        let ca = Issuer::new();
        let predicate = format!(
            r#"{{"note": "\ud83d\ude80", "runDetails": {{"builder": {{"id": "{RUNNER}"}}}}}}"#
        );
        let body = ca.attest(
            &statement("v1", &predicate),
            &[san_uri(WORKFLOW), oidc_issuer(GITHUB)],
        );
        assert_eq!(verify(&ca, &body), AttestationVerdict::Verified);
    }

    #[test]
    fn a_good_signature_from_another_ca_is_not_enough() {
        let made = Issuer::new().attest(&v1(RUNNER), &[san_uri(WORKFLOW), oidc_issuer(GITHUB)]);
        // One with the same name, and the real ones.
        assert!(matches!(
            verify(&Issuer::new(), &made),
            AttestationVerdict::ChainInvalid { .. }
        ));
        assert!(matches!(
            verify_attestation_response(&made.listing(), SHA, "a", "b").unwrap(),
            AttestationVerdict::UntrustedIssuer { .. }
        ));
    }

    #[test]
    fn flags_tampered_payload_as_signature_invalid() {
        let ca = Issuer::new();
        let mut made = ca.attest(&v1(RUNNER), &[san_uri(WORKFLOW), oidc_issuer(GITHUB)]);
        // Same subject and a builder that is trusted too, so that only the
        // signature can tell.
        made.payload = v1(&format!("{RUNNER}2")).into_bytes();
        assert!(matches!(
            verify(&ca, &made),
            AttestationVerdict::SignatureInvalid { .. }
        ));
    }

    #[test]
    fn the_time_of_signing_has_to_be_proven() {
        let ca = Issuer::new();
        let made = ca.attest(&v1(RUNNER), &[san_uri(WORKFLOW), oidc_issuer(GITHUB)]);
        let mut without = made.clone();
        without.log_entry = None;
        let mut late = made;
        late.log_entry = Some(ca.log(&late, Issuer::SIGNED + 3600));
        for (made, reason) in [(without, "no transparency log entry"), (late, "not valid")] {
            let verdict = verify(&ca, &made);
            assert!(
                matches!(&verdict, AttestationVerdict::SigningTime { reason: got } if got.contains(reason)),
                "{verdict:?}"
            );
        }
    }

    #[test]
    fn an_attestation_that_is_only_linked_is_not_called_malformed() {
        let listing = r#"{"attestations": [{"bundle": null, "bundle_url": "https://x"}]}"#;
        assert_eq!(
            verify_attestation_response(listing, SHA, "a", "b").unwrap(),
            AttestationVerdict::NotIncluded
        );
    }

    // ── Attestations that GitHub really returned ────────────────────────
    //
    // Without their inclusion proofs and download links.

    /// astral-sh/uv 0.14.0, from December 2026. The workflow is the builder.
    const SLSA_2026: &str = include_str!("../../tests/fixtures/attestations/slsa_2026.json");
    const SLSA_2026_SUBJECT: &str =
        "d7c493a1847c558b3b238c28b7dd9cb21a7594c954c6acb7132fcaae3088568b";
    /// cli/cli v2.50.0, from May 2024. The runner is the builder.
    const SLSA_2024: &str = include_str!("../../tests/fixtures/attestations/slsa_2024.json");
    const SLSA_2024_SUBJECT: &str =
        "115e1a18695fcc2e060711207f0c297f1cca8b76dd1d9cd0cf071f69ccac7422";
    /// The commit behind actions/attest-build-provenance v4.2.2, August 2026.
    const RELEASE: &str = include_str!("../../tests/fixtures/attestations/github_release.json");
    const RELEASE_SHA: &str = "4d101475d8b20a2381f78447822ac1eab6504dd8";

    #[test]
    fn real_provenance_is_verified_only_as_it_is() {
        for (listing, subject, owner, repo) in [
            (SLSA_2026, SLSA_2026_SUBJECT, "astral-sh", "uv"),
            (SLSA_2024, SLSA_2024_SUBJECT, "cli", "cli"),
        ] {
            let verify = |listing: &str, owner: &str| {
                verify_attestation_response(listing, subject, owner, repo).unwrap()
            };
            assert_eq!(verify(listing, owner), AttestationVerdict::Verified);
            assert!(matches!(
                verify(listing, "someone-else"),
                AttestationVerdict::IdentityMismatch { .. }
            ));

            // Every part of the evidence for the time counts.
            let entry = &parse_json_doc(listing).unwrap()["attestations"][0]["bundle"]["verificationMaterial"]
                ["tlogEntries"][0];
            let text = |value: &Yaml| value.as_str().unwrap().to_string();
            let time = text(&entry["integratedTime"]);
            let later = (time.parse::<i64>().unwrap() + 1).to_string();
            for (part, changed) in [
                (time, later),
                (text(&entry["logIndex"]), "1".to_string()),
                (
                    text(&entry["logId"]["keyId"]),
                    text(&entry["logId"]["keyId"]).replace('N', "M"),
                ),
                (
                    text(&entry["inclusionPromise"]["signedEntryTimestamp"]),
                    "MAAA".to_string(),
                ),
            ] {
                let tampered = listing.replace(&part, &changed);
                assert_ne!(tampered, listing, "{part}");
                assert!(
                    matches!(
                        verify(&tampered, owner),
                        AttestationVerdict::SigningTime { .. }
                    ),
                    "{part}"
                );
            }
        }
    }

    #[test]
    fn a_log_entry_for_another_attestation_proves_nothing() {
        let entry_of = |listing: &str| {
            let start = listing.find("\"tlogEntries\"").unwrap();
            let end = start + listing[start..].find("\n     ]").unwrap();
            listing[start..end].to_string()
        };
        let swapped = SLSA_2026.replace(&entry_of(SLSA_2026), &entry_of(SLSA_2024));
        assert_ne!(swapped, SLSA_2026);
        assert!(matches!(
            verify_attestation_response(&swapped, SLSA_2026_SUBJECT, "astral-sh", "uv").unwrap(),
            AttestationVerdict::SigningTime { .. }
        ));
    }

    #[test]
    fn a_release_attestation_is_verified_but_is_not_slsa() {
        let verify = |listing: &str, sha, repo| {
            verify_attestation_response(listing, sha, "Actions", repo).unwrap()
        };
        let release = |unverified: Option<&str>| AttestationVerdict::ReleaseOnly {
            tag: Some("v4.2.2".into()),
            unverified: unverified.map(str::to_string),
        };
        let repo = "attest-build-provenance";
        assert_eq!(verify(RELEASE, RELEASE_SHA, repo), release(None));
        assert_eq!(
            verify(RELEASE, RELEASE_SHA, "renamed"),
            release(Some("it names `actions/attest-build-provenance`"))
        );
        assert!(matches!(
            verify(RELEASE, SHA, repo),
            AttestationVerdict::SubjectMismatch { .. }
        ));

        let bundle = &parse_json_doc(RELEASE).unwrap()["attestations"][0]["bundle"];
        let text = |value: &Yaml| value.as_str().unwrap().to_string();
        let stamp = text(
            &bundle["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"][0]["signedTimestamp"],
        );
        let payload = text(&bundle["dsseEnvelope"]["payload"]);
        // Any changed byte of what it says (the time and the hash), of its
        // signed attributes or of its signature spoils a timestamp. The offsets
        // are those of this one, from `openssl asn1parse`.
        let good = STANDARD.decode(&stamp).unwrap();
        for index in (72..241).chain(347..608).chain(622..good.len()) {
            let mut bad = good.clone();
            bad[index] ^= 0x01;
            let listing = RELEASE.replace(&stamp, &STANDARD.encode(bad));
            let verdict = verify(&listing, RELEASE_SHA, repo);
            assert_ne!(verdict, release(None), "byte {index}");
        }
        let other = String::from_utf8(STANDARD.decode(&payload).unwrap()).unwrap();
        let other = other.replace("\"tag\":\"v4.2.2\"", "\"tag\":\"v9.9.9\"");
        let listing = RELEASE.replace(&payload, &STANDARD.encode(&other));
        assert_ne!(listing, RELEASE, "the statement should have changed");
        assert!(matches!(
            verify(&listing, RELEASE_SHA, repo),
            AttestationVerdict::SignatureInvalid { .. }
        ));
    }

    #[test]
    fn rejects_non_slsa_predicate_type() {
        let stmt = r#"{
          "_type": "https://in-toto.io/Statement/v1",
          "subject": [{"name": "x", "digest": {"sha1": "abcdef0000000000000000000000000000000000"}}],
          "predicateType": "https://example.com/other/v1",
          "predicate": {}
        }"#;
        let body = envelope_around(stmt);
        let verdict = verify_attestation_response(
            &body,
            "abcdef0000000000000000000000000000000000",
            "a",
            "b",
        )
        .unwrap();
        assert!(matches!(
            verdict,
            AttestationVerdict::UnknownPredicate { .. }
        ));
    }
}
