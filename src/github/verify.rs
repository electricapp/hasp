use crate::error::{Error, Result};
use crate::scanner::{ActionRef, RefKind};
use std::collections::HashMap;

use super::client::Api;
use super::failure::Failure;
use super::parallel::parallel_map;

// ─── Result types ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VerificationStatus {
    Verified,
    NotFound,
    MutableRef {
        resolved: Option<String>,
    },
    Skipped,
    /// SHA exists but the inline comment version doesn't match what the tag resolves to
    CommentMismatch {
        comment_version: String,
        tag_resolves_to: Option<String>,
        /// The tag that the pinned SHA actually corresponds to (reverse lookup)
        pinned_version: Option<String>,
    },
    /// GitHub could not be asked, so nothing is known about the pin.
    Unchecked {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerificationResult {
    pub(crate) action_ref: ActionRef,
    pub(crate) status: VerificationStatus,
}

// ─── Verification orchestration ───────────────────────────────────────────────

/// Check every ref, several at a time, with one status per ref in input order.
///
/// A ref that cannot be checked gets [`VerificationStatus::Unchecked`]. Only a
/// rejected token is an error, because then no ref can be checked at all.
pub(crate) fn verify_all_with_api(
    client: &(impl Api + Sync),
    refs: &[ActionRef],
) -> Result<Vec<VerificationResult>> {
    let mut index: HashMap<(String, String, &str, Option<&str>), usize> = HashMap::new();
    let mut unique: Vec<&ActionRef> = Vec::new();
    let mut slots = Vec::with_capacity(refs.len());
    for action_ref in refs {
        let slot = *index
            .entry((
                action_ref.owner.to_lowercase(),
                action_ref.repo.to_lowercase(),
                &action_ref.ref_str,
                action_ref.comment_version.as_deref(),
            ))
            .or_insert_with(|| {
                unique.push(action_ref);
                unique.len() - 1
            });
        slots.push(slot);
    }

    let checked = parallel_map(&unique, |action_ref| {
        check_ref(client, action_ref).or_else(|err| {
            if Failure::of(&err) == Some(Failure::Auth) {
                Err(err)
            } else {
                Ok((unchecked(&err, action_ref), None))
            }
        })
    })
    .into_iter()
    .collect::<Result<Vec<_>>>()?;

    Ok(refs
        .iter()
        .zip(slots)
        .map(|(action_ref, slot)| {
            let (status, tag) = checked[slot].clone();
            let mut action_ref = action_ref.clone();
            action_ref.comment_version = tag.or(action_ref.comment_version);
            VerificationResult { action_ref, status }
        })
        .collect())
}

fn unchecked(err: &Error, action_ref: &ActionRef) -> VerificationStatus {
    match action_ref.ref_kind {
        RefKind::FullSha => VerificationStatus::Unchecked {
            reason: err.msg().to_string(),
        },
        // Already reported for being mutable; only the suggested pin is lost.
        RefKind::Mutable => VerificationStatus::MutableRef { resolved: None },
    }
}

/// The status of one ref, and the tag its version comment stands for if that
/// is not the comment itself.
fn check_ref(
    client: &impl Api,
    action_ref: &ActionRef,
) -> Result<(VerificationStatus, Option<String>)> {
    let ActionRef {
        owner,
        repo,
        ref_str,
        ..
    } = action_ref;
    if action_ref.ref_kind == RefKind::Mutable {
        let resolved = client.resolve_tag(owner, repo, ref_str)?;
        return Ok((VerificationStatus::MutableRef { resolved }, None));
    }
    if !client.get_commit_signals(owner, repo, ref_str)?.exists {
        return Ok((VerificationStatus::NotFound, None));
    }
    let Some(version) = &action_ref.comment_version else {
        return Ok((VerificationStatus::Verified, None));
    };
    let mut tag_resolves_to = client.resolve_tag(owner, repo, version)?;
    // A comment may leave out the `v` that the tag has.
    let tag = if tag_resolves_to.is_none() && version.starts_with(|c: char| c.is_ascii_digit()) {
        let prefixed = format!("v{version}");
        tag_resolves_to = client.resolve_tag(owner, repo, &prefixed)?;
        tag_resolves_to.is_some().then_some(prefixed)
    } else {
        None
    };
    if tag_resolves_to.as_ref() == Some(ref_str) {
        return Ok((VerificationStatus::Verified, tag));
    }
    let status = VerificationStatus::CommentMismatch {
        comment_version: tag.clone().unwrap_or_else(|| version.clone()),
        tag_resolves_to,
        pinned_version: client.find_tag_for_sha(owner, repo, ref_str),
    };
    Ok((status, tag))
}

pub(crate) fn skip_verify(refs: &[ActionRef]) -> Vec<VerificationResult> {
    refs.iter()
        .map(|r| VerificationResult {
            action_ref: r.clone(),
            status: match r.ref_kind {
                RefKind::FullSha => VerificationStatus::Skipped,
                RefKind::Mutable => VerificationStatus::MutableRef { resolved: None },
            },
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::testing::{FakeApi, pinned};
    use super::*;

    const SHA: &str = "0123456789012345678901234567890123456789";

    fn mutable(target: &str, name: &str) -> ActionRef {
        let mut action_ref = pinned(target, name, None);
        action_ref.ref_kind = RefKind::Mutable;
        action_ref
    }

    #[test]
    fn a_failed_lookup_affects_only_its_own_ref() {
        let api = FakeApi {
            failing: vec![
                ("signals acme/down", Failure::Unavailable),
                ("resolve acme/odd", Failure::InvalidName),
            ],
            ..FakeApi::default()
        };
        let refs = [
            pinned("acme/up", SHA, None),
            pinned("acme/down", SHA, None),
            mutable("acme/odd", "a b"),
            pinned("acme/up2", SHA, None),
        ];
        let statuses: Vec<_> = verify_all_with_api(&api, &refs)
            .unwrap()
            .into_iter()
            .map(|r| r.status)
            .collect();
        assert_eq!(
            statuses,
            [
                VerificationStatus::Verified,
                VerificationStatus::Unchecked {
                    reason: Failure::Unavailable.message().into()
                },
                VerificationStatus::MutableRef { resolved: None },
                VerificationStatus::Verified,
            ]
        );
    }

    #[test]
    fn an_unresolvable_version_comment_is_not_a_pass() {
        let api = FakeApi {
            failing: vec![("resolve", Failure::RateLimited)],
            ..FakeApi::default()
        };
        let results = verify_all_with_api(&api, &[pinned("acme/a", SHA, Some("v1"))]).unwrap();
        assert!(matches!(
            results[0].status,
            VerificationStatus::Unchecked { .. }
        ));
    }

    #[test]
    fn a_rejected_token_stops_the_run() {
        let api = FakeApi {
            failing: vec![("signals", Failure::Auth)],
            ..FakeApi::default()
        };
        let err = verify_all_with_api(&api, &[pinned("acme/a", SHA, None)]).unwrap_err();
        assert_eq!(Failure::of(&err), Some(Failure::Auth));
    }

    #[test]
    fn repeats_are_looked_up_once_and_results_keep_input_order() {
        let api = FakeApi::default();
        let refs: Vec<_> = (0..30)
            .map(|i| {
                pinned(
                    &format!("{}/r{}", ["acme", "Acme"][i % 2], i / 2 % 5),
                    SHA,
                    None,
                )
            })
            .collect();
        let results = verify_all_with_api(&api, &refs).unwrap();
        assert!(results.iter().map(|r| &r.action_ref).eq(refs.iter()));
        assert_eq!(api.count("signals"), 5);
    }

    #[test]
    fn a_comment_may_leave_out_the_v_of_a_tag() {
        let api = FakeApi {
            tags: ["v1.2.3", "4.5.6"]
                .map(|tag| (tag.to_string(), SHA.to_string()))
                .into(),
            ..FakeApi::default()
        };
        for (comment, tag, verified) in [
            ("v1.2.3", "v1.2.3", true),
            ("1.2.3", "v1.2.3", true),
            ("4.5.6", "4.5.6", true),
            ("v4.5.6", "v4.5.6", false),
            ("9.9.9", "9.9.9", false),
        ] {
            let refs = [pinned("acme/a", SHA, Some(comment))];
            let result = verify_all_with_api(&api, &refs).unwrap().remove(0);
            assert_eq!(
                result.status == VerificationStatus::Verified,
                verified,
                "{comment}"
            );
            // Later checks look the tag up by this name.
            let version = result.action_ref.comment_version;
            assert_eq!(version.as_deref(), Some(tag), "{comment}");
        }
    }
}
