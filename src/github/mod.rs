mod client;
mod connector;
mod der;
mod failure;
mod json;
mod parallel;
mod provenance;
mod signing_time;
mod sigstore;
pub(crate) mod slsa;
#[cfg(test)]
pub(crate) mod testing;
mod transitive;
mod trust;
mod validate;
mod verify;
mod x509;

pub(crate) use client::{
    Api, COMPARE_FILE_LIMIT, Client, CommitSignals, CompareResult, CompareStatus,
    DEFAULT_HTTP_TIMEOUT_SECS, MAX_REQUESTS_PER_CALL, ReachabilityStatus, RepoInfo,
    create_github_download_agent, pre_resolve_api,
};
pub(crate) use failure::Failure;
pub(crate) use parallel::{WORKERS, parallel_map};
pub(crate) use provenance::{check_provenance_with_api, parse_iso8601_utc};
pub(crate) use transitive::scan_transitive_with_api;
pub(crate) use verify::{VerificationResult, VerificationStatus, skip_verify, verify_all_with_api};

/// Whether `value` can be a branch or tag name.
pub(crate) fn is_git_ref(value: &str) -> bool {
    validate::git_ref(value).is_ok()
}
