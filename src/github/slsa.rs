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
//! *release* attestation: GitHub's own statement that a tag is a commit, signed
//! by GitHub's private CA. It is not build provenance and never counts as such.

use super::json::parse_json_doc;
use super::sigstore::{self, FulcioSpki, SignerIdentity};
use crate::error::{Context, Result};
use yaml_rust2::Yaml;

const RELEASE_PREDICATE_PREFIX: &str = "https://in-toto.io/attestation/release/";

/// Known-good GitHub Actions builder prefixes. Provenance can also name the
/// workflow that ran as its builder; see `is_trusted_builder`.
const TRUSTED_BUILDER_PREFIXES: &[&str] =
    &["https://github.com/actions/", "https://actions.github.io/"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AttestationVerdict {
    /// The subject binds to the pinned SHA, the builder is trusted, the DSSE
    /// signature verifies, and the signing cert chains to Fulcio and names a
    /// workflow of this repository.
    ///
    /// The time of signing is not proven: Fulcio leaves live for ten minutes,
    /// so telling a signature made in that window from one made later with a
    /// leaked key takes a transparency log or timestamp, which hasp does not
    /// check.
    Verified {
        workflow_ref: Option<String>,
        builder_id: String,
        signer_identity: SignerIdentity,
    },
    /// No attestation was present for this SHA.
    Missing,
    /// Attestation exists but subject's sha1 digest mismatches the pinned SHA.
    SubjectMismatch {
        expected: String,
        observed: Vec<String>,
    },
    /// Attestation exists and structurally binds the subject/builder, but it
    /// carries NO verifiable cryptographic material (no cert, no signature, or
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
    /// GitHub attests that this commit is an immutable release. Not SLSA, and
    /// its signature is not verified.
    ReleaseOnly { tag: Option<String> },
    /// Attestation exists but the builder identity is not one we trust.
    UntrustedBuilder { builder_id: String },
    /// Attestation exists but the predicateType isn't SLSA v0.2 or v1.
    UnknownPredicate { predicate_type: String },
    /// Attestation cert was issued by a CA we don't recognise as Fulcio-shaped.
    /// Carries the best-effort extracted identity so callers can diagnose.
    UntrustedIssuer {
        issuer_cn: String,
        subject_uri: Option<String>,
    },
    /// Attestation's DSSE ECDSA signature does not verify against the
    /// cert's public key. This is the strongest tampering signal.
    SignatureInvalid { reason: String },
    /// The attestation cert does not chain to the bundled Sigstore
    /// public-good Fulcio intermediate. Either from a private Fulcio
    /// instance (extend the trust list) or a forgery attempt.
    ChainInvalid { reason: String },
    /// We couldn't parse the attestation bundle. Carries the parse error.
    MalformedAttestation(String),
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
    verify_against(
        sigstore::fulcio_intermediate(),
        body,
        expected_sha,
        owner,
        repo,
    )
}

/// `ca` is the CA that has to have issued the signing certs, or `None` if the
/// bundled one is unusable.
fn verify_against(
    ca: Option<&FulcioSpki>,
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
        match verify_single_attestation(ca, attestation, expected_sha, owner, repo) {
            Ok(verdict @ AttestationVerdict::Verified { .. }) => {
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
        AttestationVerdict::SignatureInvalid { .. } => 10,
        AttestationVerdict::ChainInvalid { .. } => 9,
        AttestationVerdict::IdentityMismatch { .. } => 8,
        AttestationVerdict::SubjectMismatch { .. } => 7,
        AttestationVerdict::UntrustedIssuer { .. } => 6,
        AttestationVerdict::Unsigned { .. } => 5,
        AttestationVerdict::UntrustedBuilder { .. } => 4,
        AttestationVerdict::UnknownPredicate { .. } => 3,
        AttestationVerdict::MalformedAttestation(_) => 2,
        AttestationVerdict::ReleaseOnly { .. } => 1,
        AttestationVerdict::Verified { .. } | AttestationVerdict::Missing => 0,
    }
}

fn verify_single_attestation(
    ca: Option<&FulcioSpki>,
    attestation: &Yaml,
    expected_sha: &str,
    owner: &str,
    repo: &str,
) -> Result<AttestationVerdict> {
    let statement = match extract_in_toto_statement(attestation)? {
        Ok(stmt) => stmt,
        Err(verdict) => return Ok(verdict),
    };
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
    if is_release {
        return Ok(AttestationVerdict::ReleaseOnly {
            tag: path(statement_map, &["predicate", "tag"])
                .and_then(Yaml::as_str)
                .map(str::to_string),
        });
    }

    let bundle = attestation
        .as_hash()
        .and_then(|m| field(m, "bundle"))
        .and_then(Yaml::as_hash)
        .context("attestation missing `bundle`")?;
    let identity = sigstore::extract_identity_from_bundle(bundle);

    let builder_id = extract_builder_id(statement_map);
    if !is_trusted_builder(&builder_id, identity.as_ref()) {
        return Ok(AttestationVerdict::UntrustedBuilder { builder_id });
    }

    // If we have a cert and its issuer clearly isn't Fulcio-shaped, treat
    // that as a distinct verdict rather than lumping it into `ChainInvalid`.
    if let Some(identity) = identity.as_ref()
        && identity.issuer_cn.is_some()
        && !identity.looks_like_fulcio()
    {
        return Ok(AttestationVerdict::UntrustedIssuer {
            issuer_cn: identity.issuer_cn.clone().unwrap_or_default(),
            subject_uri: identity.subject_uri.clone(),
        });
    }

    // The signature is checked before the chain so that a tampered payload is
    // flagged as such even when the chain is also bogus. Missing crypto
    // material is not a pass: it means the attestation proves nothing.
    match verify_dsse_signature(bundle) {
        DsseResult::Verified => {}
        DsseResult::Invalid(reason) => {
            return Ok(AttestationVerdict::SignatureInvalid { reason });
        }
        DsseResult::NotAttempted => {
            return Ok(AttestationVerdict::Unsigned {
                reason: "attestation bundle carries no verifiable DSSE signature \
                         (missing certificate, signature, or unsupported key type)"
                    .to_string(),
            });
        }
    }
    match sigstore::verify_chain_to(ca, bundle) {
        sigstore::ChainVerdict::VerifiedAgainstFulcio => {}
        sigstore::ChainVerdict::NoMaterial => {
            return Ok(AttestationVerdict::Unsigned {
                reason: "attestation bundle has no certificate chain to verify".to_string(),
            });
        }
        sigstore::ChainVerdict::IssuerMismatch => {
            return Ok(AttestationVerdict::ChainInvalid {
                reason: "leaf cert issuer does not match bundled Sigstore \
                         public-good Fulcio intermediate"
                    .to_string(),
            });
        }
        sigstore::ChainVerdict::SignatureInvalid => {
            return Ok(AttestationVerdict::ChainInvalid {
                reason: "leaf cert's signature does not verify against bundled \
                         Sigstore public-good Fulcio intermediate"
                    .to_string(),
            });
        }
        sigstore::ChainVerdict::Malformed(msg) => {
            return Ok(AttestationVerdict::MalformedAttestation(msg));
        }
    }

    match check_identity(identity, owner, repo) {
        Ok(signer_identity) => Ok(AttestationVerdict::Verified {
            workflow_ref: extract_workflow_ref(statement_map),
            builder_id,
            signer_identity,
        }),
        Err(reason) => Ok(AttestationVerdict::IdentityMismatch {
            reason,
            expected_repo: format!("{owner}/{repo}"),
        }),
    }
}

/// Require the signing cert to name a GitHub Actions workflow of `owner/repo`.
/// Anything missing or unreadable is a mismatch, with the reason as the error.
fn check_identity(
    identity: Option<SignerIdentity>,
    owner: &str,
    repo: &str,
) -> std::result::Result<SignerIdentity, String> {
    let identity = identity.ok_or("the identity in its certificate cannot be read")?;
    let Some(uri) = identity.subject_uri.as_deref() else {
        return Err("its certificate names no workflow (it has no URI identity)".to_string());
    };
    if !identity.is_github_actions() {
        return Err(format!(
            "its certificate for `{uri}` was issued on the word of `{}`, not GitHub Actions",
            identity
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
    Ok(identity)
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

#[derive(Debug)]
enum DsseResult {
    Verified,
    /// Bundle lacks crypto material (e.g. legacy shape with no cert) so we
    /// can't attempt verification. Signal to caller that this is a gap, not
    /// a failure.
    NotAttempted,
    /// Signature was present but failed to verify against the cert's key.
    Invalid(String),
}

/// Verify the DSSE envelope's `ECDSA_P256_SHA256` signature against the
/// attestation cert's `SubjectPublicKeyInfo`. DSSE v1 PAE is:
///   `"DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload`
/// where SP = 0x20 and LEN is ASCII-decimal byte length.
fn verify_dsse_signature(bundle: &yaml_rust2::yaml::Hash) -> DsseResult {
    let Some(envelope) = bundle
        .get(&Yaml::String("dsseEnvelope".to_string()))
        .and_then(Yaml::as_hash)
    else {
        return DsseResult::NotAttempted;
    };

    let Some(payload_type) = envelope
        .get(&Yaml::String("payloadType".to_string()))
        .and_then(Yaml::as_str)
    else {
        return DsseResult::NotAttempted;
    };
    let Some(payload_b64) = envelope
        .get(&Yaml::String("payload".to_string()))
        .and_then(Yaml::as_str)
    else {
        return DsseResult::NotAttempted;
    };
    let Ok(payload_bytes) = sigstore_base64(payload_b64) else {
        return DsseResult::Invalid("base64 decode failed for DSSE payload".into());
    };

    let Some(first_sig) = envelope
        .get(&Yaml::String("signatures".to_string()))
        .and_then(Yaml::as_vec)
        .and_then(|arr| arr.first())
        .and_then(Yaml::as_hash)
    else {
        return DsseResult::NotAttempted;
    };
    let Some(sig_b64) = first_sig
        .get(&Yaml::String("sig".to_string()))
        .and_then(Yaml::as_str)
    else {
        return DsseResult::NotAttempted;
    };
    let Ok(sig_bytes) = sigstore_base64(sig_b64) else {
        return DsseResult::Invalid("base64 decode failed for DSSE signature".into());
    };

    let Some(pubkey) = sigstore::extract_spki_ec_point_from_bundle(bundle) else {
        return DsseResult::NotAttempted;
    };

    // PAE computation.
    let mut pae: Vec<u8> = Vec::with_capacity(32 + payload_type.len() + payload_bytes.len());
    pae.extend_from_slice(b"DSSEv1 ");
    pae.extend_from_slice(payload_type.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload_type.as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload_bytes.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(&payload_bytes);

    let verifier =
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, pubkey);
    match verifier.verify(&pae, &sig_bytes) {
        Ok(()) => DsseResult::Verified,
        Err(_) => {
            DsseResult::Invalid("ECDSA_P256_SHA256 verification failed for DSSE envelope".into())
        }
    }
}

fn sigstore_base64(s: &str) -> Result<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    STANDARD
        .decode(s.trim())
        .or_else(|_| {
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            URL_SAFE_NO_PAD.decode(s.trim())
        })
        .map_err(|e| crate::error::Error::new(format!("base64 decode failed: {e}")))
}

/// Decode the DSSE payload into an in-toto Statement Yaml. The outer `Result`
/// carries hard errors; the inner `Result` distinguishes a well-formed
/// statement from a malformed-bundle verdict.
fn extract_in_toto_statement(
    attestation: &Yaml,
) -> Result<std::result::Result<Yaml, AttestationVerdict>> {
    let Some(bundle) = attestation
        .as_hash()
        .and_then(|m| m.get(&Yaml::String("bundle".to_string())))
        .and_then(Yaml::as_hash)
    else {
        return Ok(Err(AttestationVerdict::MalformedAttestation(
            "attestation missing `bundle`".to_string(),
        )));
    };
    let Some(envelope) = bundle
        .get(&Yaml::String("dsseEnvelope".to_string()))
        .and_then(Yaml::as_hash)
    else {
        return Ok(Err(AttestationVerdict::MalformedAttestation(
            "bundle missing `dsseEnvelope`".to_string(),
        )));
    };
    let payload_b64 = envelope
        .get(&Yaml::String("payload".to_string()))
        .and_then(Yaml::as_str)
        .context("dsseEnvelope missing `payload`")?;
    let decoded = base64_decode(payload_b64).context("dsseEnvelope.payload is not valid base64")?;
    let statement_text = std::str::from_utf8(&decoded)
        .context("dsseEnvelope.payload did not decode to valid UTF-8")?;
    parse_json_doc(statement_text)
        .context("dsseEnvelope.payload was not valid JSON")
        .map(Ok)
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

fn extract_workflow_ref(statement_map: &yaml_rust2::yaml::Hash) -> Option<String> {
    path(
        statement_map,
        &[
            "predicate",
            "buildDefinition",
            "externalParameters",
            "workflow",
            "ref",
        ],
    )
    .and_then(Yaml::as_str)
    .map(str::to_string)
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
fn is_trusted_builder(id: &str, signer: Option<&SignerIdentity>) -> bool {
    TRUSTED_BUILDER_PREFIXES
        .iter()
        .any(|prefix| id.starts_with(prefix))
        || signer
            .and_then(|signer| signer.subject_uri.as_deref())
            .is_some_and(|workflow| workflow == id)
}

/// Minimal base64 decoder — we already depend on the `base64` crate elsewhere
/// (Sigstore cert chain in selfcheck), so reuse it.
fn base64_decode(s: &str) -> Result<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    // DSSE envelopes are canonical base64 but tolerate padding differences.
    STANDARD
        .decode(s.trim())
        .or_else(|_| {
            // Some producers emit URL-safe base64 without padding.
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            URL_SAFE_NO_PAD.decode(s.trim())
        })
        .map_err(|e| crate::error::Error::new(format!("base64 decode failed: {e}")))
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::testing::certs::{
        Key, certificate, name, oidc_issuer, oidc_issuer_v1, san_email, san_uri,
    };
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

    /// A stand-in for Fulcio with a key the tests hold.
    struct Ca {
        key: Key,
        spki: FulcioSpki,
    }

    impl Ca {
        const NAME: &str = "sigstore-intermediate";

        fn new() -> Self {
            let key = Key::new(true);
            let spki = FulcioSpki {
                point: key.point(),
                subject: name(Self::NAME),
            };
            Self { key, spki }
        }

        /// An attestation listing with one bundle: `statement`, signed by a leaf
        /// with these extensions.
        fn attest(&self, statement: &str, extensions: &[Vec<u8>]) -> String {
            let leaf = Key::new(false);
            let cert = certificate("leaf", &leaf, Self::NAME, &self.key, extensions);
            let payload_type = "application/vnd.in-toto+json";
            let pae = format!(
                "DSSEv1 {} {payload_type} {} {statement}",
                payload_type.len(),
                statement.len()
            );
            format!(
                r#"{{"attestations": [{{"bundle": {{
                    "dsseEnvelope": {{
                        "payloadType": "{payload_type}",
                        "payload": "{}",
                        "signatures": [{{"sig": "{}"}}]
                    }},
                    "verificationMaterial": {{"certificate": {{"rawBytes": "{}"}}}}
                }}}}]}}"#,
                STANDARD.encode(statement),
                STANDARD.encode(leaf.sign(pae.as_bytes())),
                STANDARD.encode(cert),
            )
        }

        fn verify(&self, body: &str) -> AttestationVerdict {
            verify_against(Some(&self.spki), body, SHA, "a", "b").unwrap()
        }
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
        let ca = Ca::new();
        for extensions in [
            [san_uri(WORKFLOW), oidc_issuer(GITHUB)],
            [san_uri(WORKFLOW), oidc_issuer_v1(GITHUB)],
            [
                san_uri(WORKFLOW),
                oidc_issuer(&format!("{GITHUB}/some-enterprise")),
            ],
        ] {
            let verdict = ca.verify(&ca.attest(&v1(RUNNER), &extensions));
            assert!(
                matches!(&verdict, AttestationVerdict::Verified { signer_identity, .. }
                    if signer_identity.subject_uri.as_deref() == Some(WORKFLOW)),
                "{verdict:?}"
            );
        }
    }

    #[test]
    fn any_other_identity_cannot() {
        let ca = Ca::new();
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
            let verdict = ca.verify(&ca.attest(&v1(RUNNER), &extensions));
            let AttestationVerdict::IdentityMismatch { reason: got, .. } = &verdict else {
                panic!("{reason}: got {verdict:?}");
            };
            assert!(got.contains(reason), "{got}");
        }
    }

    #[test]
    fn reads_the_builder_of_every_supported_version() {
        let ca = Ca::new();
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
            let verdict = ca.verify(&ca.attest(&statement, &extensions));
            assert_eq!(
                matches!(verdict, AttestationVerdict::Verified { .. }),
                trusted,
                "{verdict:?}"
            );
        }
    }

    #[test]
    fn statements_may_escape_non_ascii_text() {
        let ca = Ca::new();
        let predicate = format!(
            r#"{{"note": "\ud83d\ude80", "runDetails": {{"builder": {{"id": "{RUNNER}"}}}}}}"#
        );
        let body = ca.attest(
            &statement("v1", &predicate),
            &[san_uri(WORKFLOW), oidc_issuer(GITHUB)],
        );
        assert!(matches!(
            ca.verify(&body),
            AttestationVerdict::Verified { .. }
        ));
    }

    #[test]
    fn a_good_signature_from_another_ca_is_not_enough() {
        let body = Ca::new().attest(&v1(RUNNER), &[san_uri(WORKFLOW), oidc_issuer(GITHUB)]);
        assert!(matches!(
            Ca::new().verify(&body),
            AttestationVerdict::ChainInvalid { .. }
        ));
        assert!(matches!(
            verify_attestation_response(&body, SHA, "a", "b").unwrap(),
            AttestationVerdict::ChainInvalid { .. }
        ));
    }

    #[test]
    fn flags_tampered_payload_as_signature_invalid() {
        let ca = Ca::new();
        let body = ca.attest(&v1(RUNNER), &[san_uri(WORKFLOW), oidc_issuer(GITHUB)]);
        // Same subject and a builder that is trusted too, so that only the
        // signature can tell.
        let tampered = body.replace(
            &STANDARD.encode(v1(RUNNER)),
            &STANDARD.encode(v1(&format!("{RUNNER}2"))),
        );
        assert_ne!(body, tampered);
        assert!(matches!(
            ca.verify(&tampered),
            AttestationVerdict::SignatureInvalid { .. }
        ));
    }

    /// What GitHub returned on 2026-12-23 for the commit behind
    /// actions/attest-build-provenance v4.2.2, without its timestamp and
    /// download link.
    const RELEASE: &str = include_str!("../../tests/fixtures/attestations/github_release.json");
    const RELEASE_SHA: &str = "4d101475d8b20a2381f78447822ac1eab6504dd8";

    #[test]
    fn a_release_attestation_is_recognized_but_is_not_slsa() {
        let verify = |sha| {
            verify_attestation_response(RELEASE, sha, "actions", "attest-build-provenance").unwrap()
        };
        assert_eq!(
            verify(RELEASE_SHA),
            AttestationVerdict::ReleaseOnly {
                tag: Some("v4.2.2".into())
            }
        );
        assert!(matches!(
            verify(SHA),
            AttestationVerdict::SubjectMismatch { .. }
        ));
    }

    #[test]
    fn verifies_the_signature_of_a_real_bundle() {
        let doc = parse_json_doc(RELEASE).unwrap();
        let attestations = field(doc.as_hash().unwrap(), "attestations").unwrap();
        let first = attestations.as_vec().unwrap()[0].as_hash().unwrap();
        let bundle = field(first, "bundle").and_then(Yaml::as_hash).unwrap();
        assert!(matches!(
            verify_dsse_signature(bundle),
            DsseResult::Verified
        ));
        // Signed by GitHub's own CA, not by Sigstore's.
        assert_eq!(
            sigstore::verify_chain_to(sigstore::fulcio_intermediate(), bundle),
            sigstore::ChainVerdict::IssuerMismatch
        );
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
