use crate::audit::{AuditFinding, Check, Severity, TrustLists};
use crate::error::{Context, Error, Result, bail};
use crate::policy::{CheckLevel, ProvenanceCheckConfig, ResolvedPolicy};
use crate::scanner::RefKind;
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use super::client::{Api, CommitSignals, ReachabilityStatus, RepoInfo};
use super::parallel::parallel_map;
use super::slsa::AttestationVerdict;
use super::verify::{VerificationResult, VerificationStatus};

const DAY: i64 = 24 * 60 * 60;

/// A fact GitHub was asked for, or the reason it could not be had.
type Fact<T> = std::result::Result<T, String>;

/// Which facts the enabled checks need about one pinned commit.
#[derive(Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // independent questions, not states
struct Needs {
    repo: bool,
    reachability: bool,
    signals: bool,
    tag_date: bool,
    slsa: bool,
}

impl Needs {
    const fn of(policy: &ResolvedPolicy, trusted_owner: bool, has_version: bool) -> Self {
        let config = &policy.checks.provenance;
        let tag_date = !config.tag_age_gap.is_off() && has_version;
        Self {
            repo: !trusted_owner
                && (!config.recent_repo.is_off() || !config.repo_reputation.is_off()),
            reachability: !config.reachability.is_off(),
            signals: tag_date
                || !config.signatures.is_off()
                || !config.fresh_commit.is_off()
                || !policy.min_age_level.is_off(),
            tag_date,
            slsa: !config.slsa_attestation.is_off(),
        }
    }

    const fn merge(&mut self, other: Self) {
        self.repo |= other.repo;
        self.reachability |= other.reachability;
        self.signals |= other.signals;
        self.tag_date |= other.tag_date;
        self.slsa |= other.slsa;
    }
}

/// One pinned commit to look up, on behalf of every ref that pins it.
struct Lookup<'a> {
    owner: &'a str,
    repo: &'a str,
    sha: &'a str,
    version: Option<&'a str>,
    needs: Needs,
}

/// What was found out. A fact that was not needed reads as an error, so a check
/// that uses one by mistake reports itself as not done instead of passing.
struct Evidence {
    repo: Fact<RepoInfo>,
    reachability: Fact<ReachabilityStatus>,
    signals: Fact<CommitSignals>,
    tag_date: Fact<Option<String>>,
    slsa: Fact<AttestationVerdict>,
}

impl Evidence {
    fn gather(client: &impl Api, lookup: &Lookup<'_>) -> Self {
        fn ask<T>(needed: bool, question: impl FnOnce() -> Result<T>) -> Fact<T> {
            if needed {
                question().map_err(|err| err.msg().to_string())
            } else {
                Err("it was not looked up".to_string())
            }
        }

        let Lookup {
            owner,
            repo,
            sha,
            version,
            needs,
        } = *lookup;
        let info = ask(needs.repo || needs.reachability, || {
            client.get_repo_info(owner, repo)
        });
        let reachability = ask(needs.reachability, || {
            let info = info
                .as_ref()
                .map_err(|reason| Error::from(reason.as_str()))?;
            client.is_commit_reachable(owner, repo, sha, &info.default_branch)
        });
        Self {
            repo: info,
            reachability,
            signals: ask(needs.signals, || {
                client.get_commit_signals(owner, repo, sha)
            }),
            tag_date: ask(needs.tag_date, || {
                version.map_or(Ok(None), |tag| {
                    client.get_tag_creation_date(owner, repo, tag)
                })
            }),
            slsa: ask(needs.slsa, || {
                Ok(match client.get_attestation(owner, repo, sha)? {
                    Some(body) => {
                        super::slsa::verify_attestation_response(&body, sha, owner, repo)?
                    }
                    None => AttestationVerdict::Missing,
                })
            }),
        }
    }
}

pub(crate) fn check_provenance_with_api(
    client: &(impl Api + Sync),
    results: &[VerificationResult],
    policy: &crate::policy::Policy,
) -> Result<Vec<AuditFinding>> {
    Ok(check_provenance_with_api_at(
        client,
        results,
        now_unix_seconds()?,
        policy,
    ))
}

fn check_provenance_with_api_at(
    client: &(impl Api + Sync),
    results: &[VerificationResult],
    now_seconds: i64,
    policy: &crate::policy::Policy,
) -> Vec<AuditFinding> {
    let trust = policy.trust_lists();

    // Collect what to ask before asking, so each fact is looked up once and
    // only if some enabled check needs it.
    let mut lookups: Vec<Lookup<'_>> = Vec::new();
    let mut index: HashMap<(String, String, &str, Option<&str>), usize> = HashMap::new();
    let mut subjects = Vec::new();
    for result in results {
        let action_ref = &result.action_ref;
        // Only commits known to exist can be looked into further.
        if action_ref.ref_kind != RefKind::FullSha
            || !matches!(
                result.status,
                VerificationStatus::Verified | VerificationStatus::CommentMismatch { .. }
            )
        {
            continue;
        }
        let resolved = policy.resolve_for_action(
            &action_ref.owner,
            &action_ref.repo,
            action_ref.path.as_deref(),
        );
        let version = version_label_for_result(result);
        let needs = Needs::of(
            &resolved,
            trust.is_trusted_owner(&action_ref.owner),
            version.is_some(),
        );
        let slot = *index
            .entry((
                action_ref.owner.to_lowercase(),
                action_ref.repo.to_lowercase(),
                &action_ref.ref_str,
                version,
            ))
            .or_insert_with(|| {
                lookups.push(Lookup {
                    owner: &action_ref.owner,
                    repo: &action_ref.repo,
                    sha: &action_ref.ref_str,
                    version,
                    needs,
                });
                lookups.len() - 1
            });
        lookups[slot].needs.merge(needs);
        subjects.push((result, resolved, version, slot));
    }

    let evidence = parallel_map(&lookups, |lookup| Evidence::gather(client, lookup));

    let mut findings = Vec::new();
    let mut repo_reported = HashSet::new();
    for (result, resolved, version, slot) in subjects {
        let mut subject = Subject {
            result,
            config: &resolved.checks.provenance,
            trusted_owner: trust.is_trusted_owner(&result.action_ref.owner),
            target: result.action_ref.target(),
            short_sha: &result.action_ref.ref_str[..result.action_ref.ref_str.len().min(12)],
            version,
            now_seconds,
            findings: &mut findings,
        };
        let evidence = &evidence[slot];
        subject.check_repository(&evidence.repo, &mut repo_reported);
        subject.check_reachability(&evidence.reachability);
        subject.check_signature(&evidence.signals);
        subject.check_commit_age(&evidence.signals, &resolved, &trust);
        subject.check_tag_age_gap(&evidence.signals, &evidence.tag_date);
        subject.check_slsa(&evidence.slsa);
    }
    findings
}

/// One ref being judged against its evidence.
struct Subject<'a> {
    result: &'a VerificationResult,
    config: &'a ProvenanceCheckConfig,
    trusted_owner: bool,
    target: String,
    short_sha: &'a str,
    /// A tag of the action's own repository that points at the pinned commit.
    version: Option<&'a str>,
    now_seconds: i64,
    findings: &'a mut Vec<AuditFinding>,
}

/// Commit date of `signals` in epoch seconds.
fn commit_seconds(signals: &Fact<CommitSignals>) -> Fact<i64> {
    signals
        .as_ref()
        .map_err(Clone::clone)?
        .commit_date
        .as_deref()
        .and_then(parse_iso8601_utc)
        .ok_or_else(|| "GitHub gave no usable date for the commit".to_string())
}

impl Subject<'_> {
    fn report(
        &mut self,
        check: Check,
        level: CheckLevel,
        severity: Severity,
        title: String,
        detail: String,
    ) {
        self.findings.push(AuditFinding {
            check,
            target: Some(self.target.clone()),
            file: self.result.action_ref.file.clone(),
            severity,
            title,
            detail,
            is_warning: level.is_warn(),
        });
    }

    fn unchecked(&mut self, check: Check, level: CheckLevel, reason: &str) {
        self.findings.push(unchecked_finding(
            check,
            level,
            &self.target,
            &self.result.action_ref.file,
            self.short_sha,
            reason,
        ));
    }

    /// Checks about the repository, reported once per repository and level. The
    /// level matters because two paths in one repository can have different
    /// policies, and a warning for one must not stand in for a denial of the
    /// other.
    fn check_repository(
        &mut self,
        repo: &Fact<RepoInfo>,
        reported: &mut HashSet<(String, Check, bool)>,
    ) {
        if self.trusted_owner {
            return;
        }
        let action_ref = &self.result.action_ref;
        let repo_key = format!("{}/{}", action_ref.owner, action_ref.repo).to_lowercase();
        let target = self.target.clone();

        let level = self.config.recent_repo;
        if !level.is_off()
            && reported.insert((repo_key.clone(), Check::RecentRepo, level.is_warn()))
        {
            let created = repo.as_ref().map_err(Clone::clone).and_then(|info| {
                info.created_at
                    .as_deref()
                    .and_then(parse_iso8601_utc)
                    .ok_or_else(|| "GitHub gave no creation date".to_string())
            });
            match created {
                Err(reason) => self.unchecked(Check::RecentRepo, level, &reason),
                Ok(created) => {
                    let age = age_since(self.now_seconds, created);
                    if age <= 30 * DAY {
                        self.report(
                            Check::RecentRepo,
                            level,
                            Severity::High,
                            format!("Recently created repository `{target}`"),
                            format!(
                                "Repository `{target}` was created only {} ago. Newly created \
                                 action repositories are a common squatting pattern. Verify \
                                 the publisher identity and project history carefully before \
                                 trusting this dependency.",
                                format_age(age)
                            ),
                        );
                    }
                }
            }
        }

        let level = self.config.repo_reputation;
        if !level.is_off() && reported.insert((repo_key, Check::RepoReputation, level.is_warn())) {
            let stars = repo.as_ref().map_err(Clone::clone).and_then(|info| {
                info.stargazers_count
                    .map(|stars| (stars, info.forks_count))
                    .ok_or_else(|| "GitHub gave no star count".to_string())
            });
            let (stars, forks) = match stars {
                Ok(counts) => counts,
                Err(reason) => return self.unchecked(Check::RepoReputation, level, &reason),
            };
            if stars < 5 && forks == Some(0) {
                self.report(
                    Check::RepoReputation,
                    level,
                    Severity::High,
                    format!("Very low-signal repository `{target}`"),
                    format!(
                        "Repository `{target}` has fewer than 5 stars and zero forks. That \
                         combination is unusually weak social proof for a workflow dependency \
                         and can indicate a newly created squatting repository."
                    ),
                );
            }
            if stars < 10 {
                self.report(
                    Check::RepoReputation,
                    level,
                    Severity::Medium,
                    format!("Low-reputation repository `{target}`"),
                    format!(
                        "Repository `{target}` has only {stars} star(s). Low-star action \
                         repositories deserve additional scrutiny unless they come from a \
                         trusted publisher."
                    ),
                );
            }
        }
    }

    fn check_reachability(&mut self, reachability: &Fact<ReachabilityStatus>) {
        let level = self.config.reachability;
        if level.is_off() {
            return;
        }
        let (target, short_sha) = (self.target.clone(), self.short_sha);
        let word = match reachability {
            Err(reason) => return self.unchecked(Check::Reachability, level, reason),
            Ok(ReachabilityStatus::Reachable) => return,
            Ok(ReachabilityStatus::Ahead) => {
                return self.report(
                    Check::Reachability,
                    level,
                    Severity::Medium,
                    format!("Commit {short_sha} is ahead of {target} default branch"),
                    format!(
                        "The pinned SHA {short_sha} contains commits not yet in the default \
                         branch. This may be from an unmerged PR or pre-release. Consider pinning \
                         to a tagged release commit instead."
                    ),
                );
            }
            Ok(ReachabilityStatus::Diverged) => "diverged",
            Ok(ReachabilityStatus::Unreachable) => "unreachable",
        };
        if let Some(tag) = self.version {
            // Creating a tag takes write access, so this commit was published by
            // the repository itself and cannot be a stray commit from a fork.
            return self.report(
                Check::Reachability,
                level,
                Severity::Medium,
                format!("Release {tag} of {target} is not on its default branch"),
                format!(
                    "The pinned SHA {short_sha} is what the repository's own tag `{tag}` points \
                     to, but it is {word} from the default branch. Projects that release from a \
                     separate branch look like this. It does mean the released code may never \
                     have been part of the branch most people review."
                ),
            );
        }
        self.report(
            Check::Reachability,
            level,
            Severity::High,
            format!("Commit {short_sha} is {word} from {target} default branch"),
            format!(
                "The pinned SHA {short_sha} exists in GitHub's object store but is not \
                 reachable from the repository's default branch. This could indicate an \
                 orphaned fork commit — an attacker can push a malicious commit to a fork \
                 and it becomes addressable by SHA from the parent repo. Verify this SHA \
                 belongs to a legitimate release tag. If it does, a `# <tag>` comment on \
                 the pin lets hasp confirm that."
            ),
        );
    }

    fn check_signature(&mut self, signals: &Fact<CommitSignals>) {
        let level = self.config.signatures;
        if level.is_off() {
            return;
        }
        let (target, short_sha) = (self.target.clone(), self.short_sha);
        match signals {
            Err(reason) => self.unchecked(Check::Signatures, level, reason),
            Ok(signals) if signals.signed => {}
            Ok(_) => self.report(
                Check::Signatures,
                level,
                Severity::Medium,
                format!("Unsigned commit {short_sha} in {target}"),
                format!(
                    "The pinned commit {short_sha} does not have a verified signature. \
                     Signed commits provide stronger provenance guarantees. Note: not all \
                     legitimate actions use signed commits."
                ),
            ),
        }
    }

    fn check_commit_age(
        &mut self,
        signals: &Fact<CommitSignals>,
        policy: &ResolvedPolicy,
        trust: &TrustLists,
    ) {
        let action_ref = &self.result.action_ref;
        let base = policy.min_sha_age_seconds.unwrap_or(0);
        let privileged = if trust.is_privileged_action(
            &action_ref.owner,
            &action_ref.repo,
            action_ref.path.as_deref(),
        ) {
            policy.security_action_min_sha_age_seconds.unwrap_or(0)
        } else {
            0
        };
        let required = base.max(privileged);
        let min_age = (required > 0 && !policy.min_age_level.is_off()).then_some(required);
        let fresh_level = self.config.fresh_commit;
        let checks_fresh = !self.trusted_owner && !fresh_level.is_off();
        if min_age.is_none() && !checks_fresh {
            return;
        }

        let (target, short_sha) = (self.target.clone(), self.short_sha);
        let age = match commit_seconds(signals) {
            Ok(committed) => age_since(self.now_seconds, committed),
            Err(reason) => {
                let level = min_age.map_or(fresh_level, |_| policy.min_age_level);
                return self.unchecked(Check::FreshCommit, level, &reason);
            }
        };
        if min_age.is_some_and(|required| age < required) {
            let by_privilege = privileged >= base && age < privileged;
            let (severity, policy_label) = if by_privilege {
                (Severity::Critical, "privileged action cooling-off policy")
            } else {
                (Severity::High, "minimum pinned-commit age policy")
            };
            self.report(
                Check::FreshCommit,
                policy.min_age_level,
                severity,
                format!("Pinned commit {short_sha} in {target} is newer than policy"),
                format!(
                    "Pinned commit {short_sha} is only {} old, which violates the {policy_label} \
                     requiring at least {} before a SHA is trusted in CI. This reduces exposure to \
                     hot supply-chain compromises that are often caught shortly after release.",
                    format_age(age),
                    format_age(required)
                ),
            );
        } else if checks_fresh && age <= 7 * DAY {
            self.report(
                Check::FreshCommit,
                fresh_level,
                Severity::Medium,
                format!("Very fresh commit {short_sha} in {target}"),
                format!(
                    "The pinned commit {short_sha} is only {} old. For non-trusted \
                     publishers this leaves very little time for community review \
                     and detection of malicious behavior. Prefer older, widely used \
                     release commits when possible.",
                    format_age(age)
                ),
            );
        }
    }

    fn check_tag_age_gap(
        &mut self,
        signals: &Fact<CommitSignals>,
        tag_date: &Fact<Option<String>>,
    ) {
        let level = self.config.tag_age_gap;
        let Some(tag) = self.version else { return };
        if level.is_off() {
            return;
        }
        let tagged = match tag_date {
            Err(reason) => return self.unchecked(Check::TagAgeGap, level, reason),
            // Lightweight tags carry no date.
            Ok(None) => return,
            Ok(Some(date)) => parse_iso8601_utc(date)
                .ok_or_else(|| "GitHub gave no usable date for the tag".to_string()),
        };
        let lag = match tagged.and_then(|tagged| Ok(age_since(tagged, commit_seconds(signals)?))) {
            Ok(lag) => lag,
            Err(reason) => return self.unchecked(Check::TagAgeGap, level, &reason),
        };
        if lag <= 90 * DAY {
            return;
        }
        let (target, short_sha) = (self.target.clone(), self.short_sha);
        let title =
            format!("Tag `{tag}` may have been retroactively applied to an old commit in {target}");
        let lag_label = format_age(lag);
        let (severity, detail) = if lag > 365 * DAY {
            (
                Severity::Critical,
                format!(
                    "Tag `{tag}` was created {lag_label} after commit {short_sha}. A gap this \
                     large strongly suggests the tag was force-pushed or retroactively \
                     created on an old commit. This is a common supply-chain \
                     attack pattern: an attacker pushes a malicious commit, \
                     then moves an existing tag to point to it."
                ),
            )
        } else {
            (
                Severity::High,
                format!(
                    "Tag `{tag}` was created {lag_label} after commit {short_sha}. Large \
                     retroactive tag gaps can indicate moved or newly created tags on old \
                     commits — a pattern used in supply-chain attacks where \
                     an attacker force-pushes a tag onto a different commit. \
                     Verify that this tag history is expected for the \
                     upstream action."
                ),
            )
        };
        self.report(Check::TagAgeGap, level, severity, title, detail);
    }

    fn check_slsa(&mut self, slsa: &Fact<AttestationVerdict>) {
        let level = self.config.slsa_attestation;
        if level.is_off() {
            return;
        }
        match slsa {
            Err(reason) => self.unchecked(Check::SlsaAttestation, level, reason),
            Ok(
                AttestationVerdict::Missing
                | AttestationVerdict::ReleaseOnly { .. }
                | AttestationVerdict::NotIncluded,
            ) if self.trusted_owner => {}
            Ok(verdict) => emit_slsa_finding(
                verdict,
                self.result,
                &self.target,
                self.short_sha,
                level,
                self.findings,
            ),
        }
    }
}

/// The finding for an enabled check that has no answer. It follows the check's
/// own level, so a check set to `deny` fails the run when it cannot be made.
pub(super) fn unchecked_finding(
    check: Check,
    level: CheckLevel,
    target: &str,
    file: &std::path::Path,
    short_sha: &str,
    reason: &str,
) -> AuditFinding {
    let name = check.name();
    AuditFinding {
        check,
        target: Some(target.to_string()),
        file: file.to_path_buf(),
        severity: Severity::High,
        title: format!("Could not check {name} of {target}@{short_sha}"),
        detail: format!(
            "The {name} check did not run for {target}@{short_sha}: {reason}. Nothing is \
             known about this aspect of the pin; it has neither passed nor failed. Run \
             hasp again, or set the check to `warn` if it can never succeed here."
        ),
        is_warning: level.is_warn(),
    }
}

fn emit_slsa_finding(
    verdict: &AttestationVerdict,
    result: &VerificationResult,
    target: &str,
    short_sha: &str,
    level: CheckLevel,
    findings: &mut Vec<AuditFinding>,
) {
    let is_warning = level.is_warn();
    let file = result.action_ref.file.clone();
    match verdict {
        AttestationVerdict::Verified => {}
        AttestationVerdict::Missing => {
            findings.push(slsa_missing_finding(
                &file, target, short_sha, None, is_warning,
            ));
        }
        AttestationVerdict::ReleaseOnly { tag, unverified } => {
            let release = (tag.as_deref().unwrap_or("unnamed"), unverified.as_deref());
            findings.push(slsa_missing_finding(
                &file,
                target,
                short_sha,
                Some(release),
                is_warning,
            ));
        }
        AttestationVerdict::NotIncluded => findings.push(unchecked_finding(
            Check::SlsaAttestation,
            level,
            target,
            &file,
            short_sha,
            "GitHub's answer has only a link to the attestation, and it leads to a storage \
             service that hasp's sandbox does not reach",
        )),
        AttestationVerdict::SigningTime { reason } => findings.push(slsa_signing_time_finding(
            &file, target, short_sha, reason, is_warning,
        )),
        AttestationVerdict::UntrustedIssuer {
            issuer_cn,
            subject_uri,
        } => findings.push(slsa_untrusted_issuer_finding(
            &file,
            target,
            issuer_cn,
            subject_uri.as_deref(),
            is_warning,
        )),
        AttestationVerdict::SignatureInvalid { reason } => findings.push(
            // Invalid signature is tampering evidence; force deny.
            slsa_signature_invalid_finding(&file, target, short_sha, reason, false),
        ),
        AttestationVerdict::ChainInvalid { reason } => findings.push(slsa_chain_invalid_finding(
            &file, target, short_sha, reason, is_warning,
        )),
        AttestationVerdict::SubjectMismatch { observed, .. } => findings.push(
            // Tampered binding always denies, regardless of policy level.
            slsa_subject_mismatch_finding(&file, target, short_sha, observed, false),
        ),
        AttestationVerdict::Unsigned { reason } => {
            findings.push(slsa_unsigned_finding(
                &file, target, short_sha, reason, is_warning,
            ));
        }
        AttestationVerdict::IdentityMismatch {
            reason,
            expected_repo,
        } => findings.push(slsa_identity_mismatch_finding(
            &file,
            target,
            reason,
            expected_repo,
            is_warning,
        )),
        AttestationVerdict::UntrustedBuilder { builder_id } => findings.push(
            slsa_untrusted_builder_finding(&file, target, short_sha, builder_id, is_warning),
        ),
        AttestationVerdict::UnknownPredicate { predicate_type } => findings.push(
            slsa_unknown_predicate_finding(&file, target, short_sha, predicate_type, is_warning),
        ),
        AttestationVerdict::MalformedAttestation(msg) => findings.push(slsa_malformed_finding(
            &file, target, short_sha, msg, is_warning,
        )),
    }
}

fn slsa_untrusted_issuer_finding(
    file: &std::path::Path,
    target: &str,
    issuer_cn: &str,
    subject_uri: Option<&str>,
    is_warning: bool,
) -> AuditFinding {
    AuditFinding {
        check: Check::SlsaAttestation,
        target: Some(target.to_string()),
        file: file.to_path_buf(),
        severity: Severity::High,
        title: format!("SLSA attestation for {target} issued by an unknown CA"),
        detail: format!(
            "The attestation's certificate was issued by `{issuer_cn}`. That is not a CA of \
             Sigstore's public instance or of GitHub that this version of hasp knows. Identity \
             in the certificate: {}. A newer hasp may know it, if GitHub or Sigstore has \
             changed CAs. Otherwise it is from a private Fulcio instance, or forged.",
            subject_uri.unwrap_or("<none>")
        ),
        is_warning,
    }
}

fn slsa_signature_invalid_finding(
    file: &std::path::Path,
    target: &str,
    short_sha: &str,
    reason: &str,
    is_warning: bool,
) -> AuditFinding {
    AuditFinding {
        check: Check::SlsaAttestation,
        target: Some(target.to_string()),
        file: file.to_path_buf(),
        severity: Severity::Critical,
        title: format!("SLSA attestation for {target} has invalid DSSE signature"),
        detail: format!(
            "DSSE signature verification failed for {short_sha} in {target}: {reason}. \
             This is the strongest tampering signal -- either the attestation body was \
             modified after signing, or the cert in the bundle does not hold the private \
             key that signed the envelope. Do not trust this attestation."
        ),
        is_warning,
    }
}

fn slsa_signing_time_finding(
    file: &std::path::Path,
    target: &str,
    short_sha: &str,
    reason: &str,
    is_warning: bool,
) -> AuditFinding {
    AuditFinding {
        check: Check::SlsaAttestation,
        target: Some(target.to_string()),
        file: file.to_path_buf(),
        severity: Severity::High,
        title: format!("SLSA attestation for {target} has no valid signing time"),
        detail: format!(
            "The attestation for {short_sha} in {target} is signed, but {reason}. The \
             certificates behind these signatures are valid for ten minutes, so without proof \
             that it was signed in that time, someone who got hold of an old key could have \
             made it."
        ),
        is_warning,
    }
}

fn slsa_chain_invalid_finding(
    file: &std::path::Path,
    target: &str,
    short_sha: &str,
    reason: &str,
    is_warning: bool,
) -> AuditFinding {
    AuditFinding {
        check: Check::SlsaAttestation,
        target: Some(target.to_string()),
        file: file.to_path_buf(),
        severity: Severity::Critical,
        title: format!("SLSA attestation for {target} cert chain is invalid"),
        detail: format!(
            "Cert-chain validation failed for {short_sha} in {target}: {reason}. Treat this \
             attestation as forged or misissued."
        ),
        is_warning,
    }
}

fn slsa_unsigned_finding(
    file: &std::path::Path,
    target: &str,
    short_sha: &str,
    reason: &str,
    is_warning: bool,
) -> AuditFinding {
    AuditFinding {
        check: Check::SlsaAttestation,
        target: Some(target.to_string()),
        file: file.to_path_buf(),
        severity: Severity::High,
        title: format!(
            "SLSA attestation for {target} is present but not cryptographically verified"
        ),
        detail: format!(
            "An attestation exists for {short_sha} in {target} and binds the subject and \
             builder, but {reason}. hasp will NOT report this as verified: an unsigned \
             attestation proves nothing — anyone who can publish to the repo could assert \
             an arbitrary subject SHA under a trusted builder id. Require a fully signed \
             Sigstore bundle (DSSE signature + Fulcio cert chain)."
        ),
        is_warning,
    }
}

fn slsa_identity_mismatch_finding(
    file: &std::path::Path,
    target: &str,
    reason: &str,
    expected_repo: &str,
    is_warning: bool,
) -> AuditFinding {
    AuditFinding {
        check: Check::SlsaAttestation,
        target: Some(target.to_string()),
        file: file.to_path_buf(),
        severity: Severity::High,
        title: format!("SLSA attestation for {target} signed by an unexpected identity"),
        detail: format!(
            "The attestation is validly signed, but {reason}. Anyone can get a Fulcio \
             certificate for their own identity, so this does not prove that the release \
             pipeline of `{expected_repo}` built this artifact. If `{expected_repo}` \
             legitimately builds via a reusable workflow in another repo, confirm that \
             identity is expected; otherwise treat this as a forged or misattributed \
             attestation."
        ),
        is_warning,
    }
}

/// `release_tag` is set when GitHub has recorded the commit as an immutable
/// release. That is worth telling apart from "nothing at all", but it is a
/// statement about the tag, not about how anything was built.
fn slsa_missing_finding(
    file: &std::path::Path,
    target: &str,
    short_sha: &str,
    release: Option<(&str, Option<&str>)>,
    is_warning: bool,
) -> AuditFinding {
    let recorded = match release {
        None => String::new(),
        Some((tag, None)) => format!(
            " GitHub does confirm, in a signed release attestation that hasp verified, that the \
             immutable release `{tag}` is this commit. That says nothing about the build."
        ),
        Some((tag, Some(reason))) => format!(
            " There is a release attestation saying that the immutable release `{tag}` is this \
             commit, but hasp could not verify it: {reason}. It says nothing about the build \
             either way."
        ),
    };
    AuditFinding {
        check: Check::SlsaAttestation,
        target: Some(target.to_string()),
        file: file.to_path_buf(),
        severity: Severity::Medium,
        title: format!("No SLSA attestation published for {target}"),
        detail: format!(
            "GitHub has no build attestation for commit {short_sha} in {target}.{recorded} SLSA \
             attestations provide positive evidence that the pinned SHA was produced by an \
             advertised CI workflow, which is a stronger provenance guarantee than pinning alone."
        ),
        is_warning,
    }
}

fn slsa_subject_mismatch_finding(
    file: &std::path::Path,
    target: &str,
    short_sha: &str,
    observed: &[String],
    is_warning: bool,
) -> AuditFinding {
    AuditFinding {
        check: Check::SlsaAttestation,
        target: Some(target.to_string()),
        file: file.to_path_buf(),
        severity: Severity::Critical,
        title: format!("SLSA attestation for {target} does not bind to pinned SHA"),
        detail: format!(
            "The SLSA attestation on GitHub for {target} references subjects {observed:?} \
             but we asked for {short_sha}. This mismatch could indicate a tampered \
             bundle, an attestation moved from a different SHA, or a bug in the \
             publisher's release pipeline. Investigate before trusting the pinned SHA."
        ),
        is_warning,
    }
}

fn slsa_untrusted_builder_finding(
    file: &std::path::Path,
    target: &str,
    short_sha: &str,
    builder_id: &str,
    is_warning: bool,
) -> AuditFinding {
    AuditFinding {
        check: Check::SlsaAttestation,
        target: Some(target.to_string()),
        file: file.to_path_buf(),
        severity: Severity::High,
        title: format!("SLSA attestation for {target} signed by untrusted builder"),
        detail: format!(
            "The SLSA attestation for {short_sha} in {target} was emitted by `{builder_id}`, \
             which is neither a GitHub Actions runner identity (`https://github.com/actions/...`) \
             nor the workflow named in the signing certificate. Verify the builder matches \
             what the upstream publisher claims."
        ),
        is_warning,
    }
}

fn slsa_unknown_predicate_finding(
    file: &std::path::Path,
    target: &str,
    short_sha: &str,
    predicate_type: &str,
    is_warning: bool,
) -> AuditFinding {
    AuditFinding {
        check: Check::SlsaAttestation,
        target: Some(target.to_string()),
        file: file.to_path_buf(),
        severity: Severity::Medium,
        title: format!("SLSA attestation for {target} uses unknown predicate type"),
        detail: format!(
            "The attestation for {short_sha} uses predicateType `{predicate_type}`, not a \
             recognized SLSA provenance version. hasp can only verify \
             `https://slsa.dev/provenance/v0.1`, v0.2 and v1 statements."
        ),
        is_warning,
    }
}

fn slsa_malformed_finding(
    file: &std::path::Path,
    target: &str,
    short_sha: &str,
    msg: &str,
    is_warning: bool,
) -> AuditFinding {
    AuditFinding {
        check: Check::SlsaAttestation,
        target: Some(target.to_string()),
        file: file.to_path_buf(),
        severity: Severity::Medium,
        title: format!("SLSA attestation for {target} is malformed"),
        detail: format!("Attestation bundle for {short_sha} could not be validated: {msg}."),
        is_warning,
    }
}

const fn age_since(later_seconds: i64, earlier_seconds: i64) -> i64 {
    if later_seconds <= earlier_seconds {
        0
    } else {
        later_seconds - earlier_seconds
    }
}

fn format_age(seconds: i64) -> String {
    let days = seconds / 86_400;
    if days <= 0 {
        "less than a day".to_string()
    } else if days == 1 {
        "1 day".to_string()
    } else {
        format!("{days} days")
    }
}

pub(super) fn version_label_for_result(result: &VerificationResult) -> Option<&str> {
    match &result.status {
        VerificationStatus::Verified => result.action_ref.comment_version.as_deref(),
        VerificationStatus::CommentMismatch { pinned_version, .. } => pinned_version.as_deref(),
        VerificationStatus::NotFound
        | VerificationStatus::MutableRef { .. }
        | VerificationStatus::Skipped
        | VerificationStatus::Unchecked { .. } => None,
    }
}

// ─── Date/time utilities ─────────────────────────────────────────────────────

pub(crate) fn parse_iso8601_utc(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    // Accept both "2024-01-01T00:00:00Z" (20 bytes) and
    // "2024-01-01T00:00:00.000Z" (with fractional seconds, variable length).
    // Minimum length is 20 ("YYYY-MM-DDTHH:MM:SSZ").
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || *bytes.last()? != b'Z'
    {
        return None;
    }

    // Validate the seconds field ends at byte 19 (either 'Z' or '.')
    if bytes[19] != b'Z' && bytes[19] != b'.' {
        return None;
    }

    let year = i32::try_from(parse_digits(bytes, 0, 4)?).ok()?;
    let month = u32::try_from(parse_digits(bytes, 5, 2)?).ok()?;
    let day = u32::try_from(parse_digits(bytes, 8, 2)?).ok()?;
    let hour = parse_digits(bytes, 11, 2)?;
    let minute = parse_digits(bytes, 14, 2)?;
    let second = parse_digits(bytes, 17, 2)?;

    let days = days_from_civil(year, month, day)?;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn parse_digits(bytes: &[u8], start: usize, len: usize) -> Option<i64> {
    let mut value = 0_i64;
    for byte in bytes.get(start..start + len)? {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + i64::from(byte - b'0');
    }
    Some(value)
}

fn days_from_civil(year: i32, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let max_day = match month {
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > max_day {
        return None;
    }

    let year = year - i32::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    // month is 1..=12 and day is 1..=31, so i32::try_from is infallible here
    let month_i32 = i32::try_from(month).ok()?;
    let day_i32 = i32::try_from(day).ok()?;
    let month_prime = month_i32 + if month > 2 { -3 } else { 9 };
    let doy = (153 * month_prime + 2) / 5 + day_i32 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(i64::from(era) * 146_097 + i64::from(doe) - 719_468)
}

fn now_unix_seconds() -> Result<i64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("System clock is before the UNIX epoch; commit age checks cannot be trusted")?
        .as_secs();
    if secs <= 1_000_000_000 {
        bail!(
            "System clock appears invalid (before ~2001); --min-sha-age would be silently defeated"
        );
    }
    i64::try_from(secs).context("system clock timestamp overflows i64")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::failure::Failure;
    use super::super::testing::{FakeApi, pinned};
    use super::*;
    use crate::policy::Policy;

    const SHA: &str = "0123456789012345678901234567890123456789";
    const NOW: &str = "2026-03-26T00:00:00Z";

    fn test_policy(
        min_sha_age_seconds: Option<i64>,
        security_action_min_sha_age_seconds: Option<i64>,
    ) -> Policy {
        let mut p = Policy::default();
        p.min_sha_age_seconds = min_sha_age_seconds;
        p.security_action_min_sha_age_seconds = security_action_min_sha_age_seconds;
        p
    }

    fn verified(target: &str, comment: Option<&str>) -> VerificationResult {
        VerificationResult {
            action_ref: pinned(target, SHA, comment),
            status: VerificationStatus::Verified,
        }
    }

    fn check(api: &FakeApi, results: &[VerificationResult], policy: &Policy) -> Vec<AuditFinding> {
        check_provenance_with_api_at(api, results, parse_iso8601_utc(NOW).unwrap(), policy)
    }

    fn committed(date: &str) -> FakeApi {
        let mut api = FakeApi::default();
        api.signals.commit_date = Some(date.into());
        api
    }

    fn of(findings: &[AuditFinding], check: Check) -> Vec<&AuditFinding> {
        findings.iter().filter(|f| f.check == check).collect()
    }

    #[test]
    fn parse_iso8601_utc_to_epoch_seconds() {
        assert_eq!(parse_iso8601_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601_utc("1970-01-02T00:00:00Z"), Some(86_400));
    }

    #[test]
    fn parse_iso8601_utc_handles_fractional_seconds() {
        // GitHub API may return fractional seconds like "2024-01-01T00:00:00.000Z"
        assert_eq!(parse_iso8601_utc("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(
            parse_iso8601_utc("1970-01-02T00:00:00.123456Z"),
            Some(86_400)
        );
    }

    #[test]
    fn flags_fresh_untrusted_commits() {
        let findings = check(
            &committed("2026-03-24T00:00:00Z"),
            &[verified("sneaky/deploy", None)],
            &test_policy(None, None),
        );
        assert!(
            findings
                .iter()
                .any(|f| f.title.contains("Very fresh commit"))
        );
    }

    #[test]
    fn retroactive_tags_get_worse_with_the_gap() {
        for (commit, tag, severity) in [
            ("2025-06-01T00:00:00Z", "2025-08-01T00:00:00Z", None),
            (
                "2025-06-01T00:00:00Z",
                "2025-12-01T00:00:00Z",
                Some(Severity::High),
            ),
            (
                "2024-01-01T00:00:00Z",
                "2025-06-01T00:00:00Z",
                Some(Severity::Critical),
            ),
        ] {
            let mut api = committed(commit);
            api.tag_date = Some(tag.into());
            let findings = check(
                &api,
                &[verified("actions/checkout", Some("v4"))],
                &test_policy(None, None),
            );
            let gap = of(&findings, Check::TagAgeGap);
            assert_eq!(gap.first().map(|f| f.severity), severity, "{commit} {tag}");
        }
    }

    #[test]
    fn flags_recent_low_reputation_repositories() {
        let mut api = FakeApi::default();
        api.repo.created_at = Some("2026-03-10T00:00:00Z".into());
        api.repo.stargazers_count = Some(3);
        api.repo.forks_count = Some(0);
        let findings = check(
            &api,
            &[verified("sneaky/deploy", None)],
            &test_policy(None, None),
        );
        for title in [
            "Recently created repository",
            "Low-reputation repository",
            "Very low-signal repository",
        ] {
            assert!(findings.iter().any(|f| f.title.contains(title)), "{title}");
        }
    }

    #[test]
    fn flags_sha_age_policy_for_privileged_actions() {
        let findings = check(
            &committed("2026-03-20T00:00:00Z"),
            &[verified("sneaky/security-scan", None)],
            &test_policy(Some(2 * DAY), Some(30 * DAY)),
        );
        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::Critical && finding.title.contains("newer than policy")
        }));
    }

    #[test]
    fn an_age_flag_is_a_requirement_but_the_general_freshness_hint_is_not() {
        let mut policy = Policy::default();
        policy.merge_cli(&crate::cli::Args {
            min_sha_age_seconds: Some(2 * DAY),
            ..crate::cli::Args::default()
        });
        let fresh = |date: &str| -> Vec<(bool, bool)> {
            check(&committed(date), &[verified("acme/tool", None)], &policy)
                .iter()
                .filter(|f| f.check == Check::FreshCommit)
                .map(|f| (f.title.contains("newer than policy"), f.is_warning))
                .collect()
        };
        assert_eq!(fresh("2026-03-25T12:00:00Z"), [(true, false)], "12h old");
        assert_eq!(fresh("2026-03-21T00:00:00Z"), [(false, true)], "5d old");
        assert_eq!(fresh("2026-01-01T00:00:00Z"), [], "old enough");
    }

    #[test]
    fn a_healthy_trusted_action_has_no_findings() {
        let findings = check(
            &FakeApi::default(),
            &[verified("actions/checkout", None)],
            &test_policy(Some(2 * DAY), Some(30 * DAY)),
        );
        assert_eq!(findings, []);
    }

    /// Each failed question yields one "could not check" per check that needed
    /// the answer, at that check's level, and no verdict of any kind.
    #[test]
    fn failed_lookups_are_reported_as_unchecked_and_nothing_else() {
        for (question, checks) in [
            (
                "repo",
                &[
                    Check::RecentRepo,
                    Check::RepoReputation,
                    Check::Reachability,
                ][..],
            ),
            ("reachable", &[Check::Reachability]),
            (
                "signals",
                &[Check::Signatures, Check::FreshCommit, Check::TagAgeGap],
            ),
            ("tag_date", &[Check::TagAgeGap]),
            ("attestation", &[Check::SlsaAttestation]),
        ] {
            let mut api = FakeApi {
                failing: vec![(question, Failure::RateLimited)],
                tag_date: Some("2024-01-02T00:00:00Z".into()),
                ..FakeApi::default()
            };
            api.signals.signed = true;
            let policy = test_policy(Some(2 * DAY), None);
            let mut findings = check(&api, &[verified("acme/a", Some("v1"))], &policy);
            // What an untrusted owner without SLSA always gets.
            findings.retain(|f| !f.title.starts_with("No SLSA attestation"));

            assert_eq!(
                findings.iter().map(|f| f.check).collect::<Vec<_>>(),
                checks,
                "{question}"
            );
            for finding in &findings {
                assert!(
                    finding.title.starts_with("Could not check"),
                    "{question}: {}",
                    finding.title
                );
                assert!(finding.detail.contains(Failure::RateLimited.message()));
                // The default policy denies on these and warns on the others.
                let denied = [Check::Reachability, Check::RecentRepo, Check::TagAgeGap];
                assert_eq!(
                    finding.is_warning,
                    !denied.contains(&finding.check),
                    "{}",
                    finding.title
                );
            }
        }
    }

    #[test]
    fn missing_facts_in_an_answer_are_not_a_pass() {
        let mut api = FakeApi::default();
        api.signals.commit_date = None;
        api.repo.created_at = None;
        api.repo.stargazers_count = None;
        let findings = check(&api, &[verified("acme/a", None)], &test_policy(None, None));
        for check in [Check::FreshCommit, Check::RecentRepo, Check::RepoReputation] {
            let found = of(&findings, check);
            assert!(
                found.len() == 1 && found[0].title.starts_with("Could not check"),
                "{}: {found:?}",
                check.name()
            );
        }
    }

    #[test]
    fn a_tagged_release_off_the_default_branch_is_not_called_an_orphan() {
        for reachability in [
            ReachabilityStatus::Diverged,
            ReachabilityStatus::Unreachable,
        ] {
            let api = FakeApi {
                reachability,
                ..FakeApi::default()
            };
            let severity = |comment| {
                let results = [verified("github/codeql-action", comment)];
                let findings = check(&api, &results, &test_policy(None, None));
                let found = of(&findings, Check::Reachability);
                (found[0].severity, found[0].title.clone())
            };
            assert_eq!(severity(None).0, Severity::High);
            assert_eq!(
                severity(Some("v3")),
                (
                    Severity::Medium,
                    "Release v3 of github/codeql-action is not on its default branch".into()
                )
            );
        }
    }

    #[test]
    fn checks_that_are_off_ask_nothing() {
        let mut policy = test_policy(None, None);
        let levels = &mut policy.checks.provenance;
        levels.reachability = CheckLevel::Off;
        levels.signatures = CheckLevel::Off;
        levels.tag_age_gap = CheckLevel::Off;
        levels.repo_reputation = CheckLevel::Off;
        levels.recent_repo = CheckLevel::Off;
        levels.slsa_attestation = CheckLevel::Off;
        let api = FakeApi::default();
        assert_eq!(check(&api, &[verified("acme/a", Some("v1"))], &policy), []);
        assert_eq!(*api.calls.lock().unwrap(), ["signals acme/a"]);
    }

    /// One path of the repository is exempt; that must not exempt the others.
    #[test]
    fn repository_checks_follow_the_policy_of_each_path() {
        let yaml = "
version: 1
actions:
  - match: acme/r/sub
    checks:
      provenance: { recent-repo: off, repo-reputation: off }
  - match: acme/r/lenient
    checks:
      provenance: { recent-repo: warn }
";
        let dir = std::env::temp_dir().join(format!("hasp-paths-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(Policy::policy_path(&dir), yaml).unwrap();
        let policy = Policy::load(&dir).unwrap().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let mut api = FakeApi::default();
        api.repo.created_at = Some("2026-03-20T00:00:00Z".into());
        let results = ["acme/r/sub", "acme/r/lenient", "acme/r", "acme/r/other"]
            .map(|target| verified(target, None));
        let findings = check(&api, &results, &policy);
        let recent: Vec<_> = of(&findings, Check::RecentRepo)
            .iter()
            .map(|f| (f.target.clone().unwrap(), f.is_warning))
            .collect();
        assert_eq!(
            recent,
            [("acme/r/lenient".into(), true), ("acme/r".into(), false)]
        );
    }

    #[test]
    fn findings_follow_the_order_of_the_refs() {
        let api = FakeApi {
            reachability: ReachabilityStatus::Diverged,
            ..FakeApi::default()
        };
        let targets: Vec<String> = (0..20).map(|i| format!("actions/r{i}")).collect();
        let results: Vec<_> = targets.iter().map(|t| verified(t, None)).collect();
        let findings = check(&api, &results, &test_policy(None, None));
        let found: Vec<_> = findings.into_iter().map(|f| f.target.unwrap()).collect();
        assert_eq!(found, targets);
    }
}
