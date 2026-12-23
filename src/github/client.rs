use crate::error::{Context, Result, bail};
use crate::token::{SecureToken, scrub_string};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicU32, Ordering},
};
use std::time::{Duration, Instant};
use ureq::config::Config;
use ureq::http::{HeaderValue, Uri};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;
use yaml_rust2::Yaml;

use super::connector::pinned_agent;
use super::failure::Failure;
use super::json::{
    api_url, find_tag_in_parsed_list, key_author, key_commit, key_committer, key_date, key_status,
    key_verification, key_verified, parse_compare_response, parse_contents_body,
    parse_git_ref_target, parse_git_tag_info, parse_json_doc, parse_repo_info, yaml_field_cached,
};
use super::validate;

// ─── Result types ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepoInfo {
    pub(crate) default_branch: String,
    pub(crate) created_at: Option<String>,
    pub(crate) stargazers_count: Option<u64>,
    pub(crate) forks_count: Option<u64>,
}

/// How the new commit of a comparison relates to the old one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompareStatus {
    Ahead,
    Behind,
    Diverged,
    Identical,
}

impl CompareStatus {
    /// GitHub's own name for the status, also used on the wire between
    /// hasp's processes.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Ahead => "ahead",
            Self::Behind => "behind",
            Self::Diverged => "diverged",
            Self::Identical => "identical",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        [Self::Ahead, Self::Behind, Self::Diverged, Self::Identical]
            .into_iter()
            .find(|status| status.name() == name)
    }
}

/// GitHub lists at most this many files in a comparison, so a count that
/// reaches it means "this many or more".
pub(crate) const COMPARE_FILE_LIMIT: u32 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompareResult {
    pub(crate) owner: String,
    pub(crate) repo: String,
    pub(crate) old_sha: String,
    pub(crate) new_sha: String,
    pub(crate) status: CompareStatus,
    pub(crate) ahead_by: u32,
    pub(crate) behind_by: u32,
    pub(crate) files_changed: u32,
    /// First lines of the oldest few of the `ahead_by` commits.
    pub(crate) commit_summaries: Vec<String>,
    pub(crate) html_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReachabilityStatus {
    /// Commit is an ancestor of the default branch
    Reachable,
    /// Commit is ahead of the default branch (e.g. unreleased, PR)
    Ahead,
    /// Commit history has diverged — possible orphaned fork commit
    Diverged,
    /// No common history with the default branch (404 from compare API)
    Unreachable,
}

/// Read-only questions about GitHub repositories.
///
/// An `Err` always means "could not find out", never "no": its outermost
/// message is that of a [`Failure`].
pub(crate) trait Api {
    /// Existence, signature and date of a commit.
    fn get_commit_signals(&self, owner: &str, repo: &str, sha: &str) -> Result<CommitSignals>;
    fn resolve_tag(&self, owner: &str, repo: &str, tag: &str) -> Result<Option<String>>;
    /// Best-effort label for a commit whose version comment is already known to
    /// be wrong, so failing to find one hides nothing.
    fn find_tag_for_sha(&self, owner: &str, repo: &str, sha: &str) -> Option<String>;
    fn get_repo_info(&self, owner: &str, repo: &str) -> Result<RepoInfo>;
    fn is_commit_reachable(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        default_branch: &str,
    ) -> Result<ReachabilityStatus>;
    /// When an annotated tag was made. `None` for a lightweight or missing tag.
    fn get_tag_creation_date(&self, owner: &str, repo: &str, tag: &str) -> Result<Option<String>>;
    fn get_action_yml(
        &self,
        owner: &str,
        repo: &str,
        path: Option<&str>,
        sha: &str,
    ) -> Result<Option<String>>;
    fn compare_commits(
        &self,
        owner: &str,
        repo: &str,
        base: &str,
        head: &str,
    ) -> Result<CompareResult>;
    /// Raw attestation listing for a commit, or `None` when there is none.
    fn get_attestation(&self, owner: &str, repo: &str, sha: &str) -> Result<Option<String>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommitSignals {
    pub(crate) exists: bool,
    pub(crate) signed: bool,
    /// The later of the author and committer dates. A rebase or cherry-pick
    /// keeps the old author date, so that alone would make a new commit look
    /// old. Both are set by whoever makes the commit and can be forged.
    pub(crate) commit_date: Option<String>,
}

impl CommitSignals {
    pub(crate) const fn missing() -> Self {
        Self {
            exists: false,
            signed: false,
            commit_date: None,
        }
    }
}

// ─── Internal types ──────────────────────────────────────────────────────────

pub(super) struct GitObject {
    pub(super) kind: String,
    pub(super) sha: String,
}

pub(super) struct AnnotatedTagInfo {
    pub(super) object: GitObject,
    pub(super) tagger_date: Option<String>,
}

// ─── TLS pinning ─────────────────────────────────────────────────────────────

// SPKI SHA-256 pins for GitHub's certificate hierarchies. Pinning is an
// *additional* constraint on top of standard WebPKI validation (see
// `PinnedCertVerifier`): the chain that validates must contain a pinned key.
//
// Two hierarchies must be covered because `hasp self-check` follows GitHub's
// 302 redirect from github.com to the release-asset CDN:
//   * api.github.com / github.com  → Sectigo (first three pins)
//   * release-assets.githubusercontent.com / objects.githubusercontent.com
//       → Let's Encrypt
// All Let's Encrypt intermediates that can currently appear in a chain are
// pinned, so routine rotation does not break the integrity check: Y* are in use
// or on standby until 2028-09-02; R1x and E* no longer issue and expire
// 2027-03-12.
const PINNED_SPKI_HASHES: &[[u8; 32]] = &[
    [
        0xb6, 0xdf, 0x51, 0x92, 0xc7, 0x52, 0x04, 0x68, 0xa2, 0x79, 0x38, 0xb2, 0x5a, 0x45, 0x3c,
        0x83, 0x73, 0x0e, 0x98, 0x2a, 0xdf, 0x31, 0xcb, 0xd7, 0x0c, 0x60, 0xb8, 0x64, 0x02, 0xec,
        0xf6, 0xb8,
    ],
    [
        0x65, 0x26, 0xa0, 0xbc, 0x3c, 0xe3, 0x96, 0xd2, 0xe4, 0x7b, 0x05, 0xc4, 0x06, 0xe0, 0xf1,
        0x23, 0x3a, 0x56, 0xfd, 0xda, 0x55, 0xc3, 0x52, 0x6e, 0xbe, 0xf9, 0x9d, 0xd2, 0x18, 0x64,
        0xcd, 0xd6,
    ],
    [
        0xb0, 0xb5, 0x63, 0x35, 0x46, 0x85, 0x61, 0xf5, 0xbb, 0x9f, 0xa1, 0x2d, 0x80, 0x17, 0x84,
        0xa6, 0x33, 0xa5, 0x72, 0x70, 0x5d, 0x34, 0xf3, 0x2b, 0x64, 0x34, 0x45, 0xdf, 0xa8, 0xb0,
        0x05, 0xd1,
    ],
    // R10 (Let's Encrypt RSA) intermediate
    [
        0x2b, 0xba, 0xd9, 0x3a, 0xb5, 0xc7, 0x92, 0x79, 0xec, 0x12, 0x15, 0x07, 0xf2, 0x72, 0xcb,
        0xe0, 0xc6, 0x64, 0x7a, 0x3a, 0xae, 0x52, 0xe2, 0x2f, 0x38, 0x8a, 0xfa, 0xb4, 0x26, 0xb4,
        0xad, 0xba,
    ],
    // R11 (Let's Encrypt RSA) intermediate
    [
        0x6d, 0xda, 0xc1, 0x86, 0x98, 0xf7, 0xf1, 0xf7, 0xe1, 0xc6, 0x9b, 0x9b, 0xce, 0x42, 0x0d,
        0x97, 0x4a, 0xc6, 0xf9, 0x4c, 0xa8, 0xb2, 0xc7, 0x61, 0x70, 0x16, 0x23, 0xf9, 0x9c, 0x76,
        0x7d, 0xc7,
    ],
    // R12 (Let's Encrypt RSA) intermediate
    [
        0x91, 0x9c, 0x0d, 0xf7, 0xa7, 0x87, 0xb5, 0x97, 0xed, 0x05, 0x6a, 0xce, 0x65, 0x4b, 0x1d,
        0xe9, 0xc0, 0x38, 0x7a, 0xcf, 0x34, 0x9f, 0x73, 0x73, 0x4a, 0x4f, 0xd7, 0xb5, 0x8c, 0xf6,
        0x12, 0xa4,
    ],
    // R13 (Let's Encrypt RSA) intermediate
    [
        0x02, 0x54, 0x90, 0x86, 0x0b, 0x49, 0x8a, 0xb7, 0x3c, 0x6a, 0x12, 0xf2, 0x7a, 0x49, 0xad,
        0x5f, 0xe2, 0x30, 0xfa, 0xfe, 0x3a, 0xc8, 0xf6, 0x11, 0x2c, 0x9b, 0x7d, 0x0a, 0xad, 0x46,
        0x94, 0x1d,
    ],
    // E5 (Let's Encrypt ECDSA) intermediate
    [
        0x35, 0x86, 0xd4, 0xec, 0xf0, 0x70, 0x57, 0x8c, 0xbd, 0x27, 0xae, 0xdc, 0xe2, 0x0b, 0x96,
        0x4e, 0x48, 0xbc, 0x14, 0x9f, 0xae, 0xb9, 0xda, 0xd7, 0x2f, 0x46, 0xb8, 0x57, 0x86, 0x91,
        0x72, 0xb8,
    ],
    // E6 (Let's Encrypt ECDSA) intermediate
    [
        0xd0, 0x16, 0xe1, 0xfe, 0x31, 0x19, 0x48, 0xac, 0xa6, 0x4f, 0x2d, 0xe4, 0x4c, 0xe8, 0x6c,
        0x9a, 0x51, 0xca, 0x04, 0x1d, 0xf6, 0x10, 0x3b, 0xb5, 0x2a, 0x88, 0xeb, 0x3f, 0x76, 0x1f,
        0x57, 0xd7,
    ],
    // E7 (Let's Encrypt ECDSA) intermediate
    [
        0xcb, 0xbc, 0x55, 0x9b, 0x44, 0xd5, 0x24, 0xd6, 0xa1, 0x32, 0xbd, 0xac, 0x67, 0x27, 0x44,
        0xda, 0x34, 0x07, 0xf1, 0x2a, 0xae, 0x5d, 0x5f, 0x72, 0x2c, 0x5f, 0x6c, 0x79, 0x13, 0x87,
        0x1c, 0x75,
    ],
    // E8 (Let's Encrypt ECDSA) intermediate
    [
        0x88, 0x5b, 0xf0, 0x57, 0x22, 0x52, 0xc6, 0x74, 0x1d, 0xc9, 0xa5, 0x2f, 0x50, 0x44, 0x48,
        0x7f, 0xef, 0x2a, 0x93, 0xb8, 0x11, 0xcd, 0xed, 0xfa, 0xd7, 0x62, 0x4c, 0xc2, 0x83, 0xb7,
        0xcd, 0xd5,
    ],
    // YE1 (Let's Encrypt ECDSA) intermediate
    [
        0x6e, 0xbc, 0xef, 0xb4, 0x21, 0x0b, 0x08, 0x86, 0x54, 0xa3, 0x8b, 0x03, 0xfe, 0xa3, 0xd7,
        0xd1, 0xc7, 0x11, 0xb4, 0xfb, 0x1d, 0xdc, 0x36, 0x3a, 0x45, 0xf9, 0xb1, 0xa4, 0xe5, 0x3d,
        0xa0, 0x1e,
    ],
    // YE2 (Let's Encrypt ECDSA) intermediate
    [
        0xb3, 0xfb, 0x5d, 0x00, 0xe9, 0x94, 0xcd, 0xdf, 0x2c, 0xc9, 0xa4, 0xee, 0xa9, 0xf8, 0x06,
        0xbc, 0x57, 0x27, 0xe8, 0x3c, 0xc0, 0xe4, 0x29, 0x9b, 0xf9, 0x56, 0xf2, 0xd5, 0x24, 0xfe,
        0x53, 0x76,
    ],
    // YE3 (Let's Encrypt ECDSA, backup) intermediate
    [
        0xa6, 0x98, 0xa2, 0x08, 0x24, 0xbe, 0x04, 0xe4, 0x7a, 0x1a, 0x33, 0xc4, 0xfa, 0x48, 0x87,
        0x31, 0xbe, 0x92, 0x01, 0x1f, 0x23, 0xa3, 0x1e, 0x90, 0x0e, 0x2c, 0xa2, 0x6c, 0x9c, 0x2a,
        0xcf, 0xce,
    ],
    // YR1 (Let's Encrypt RSA) intermediate
    [
        0x2e, 0x83, 0x07, 0x06, 0x8b, 0x6d, 0xb6, 0x20, 0xe4, 0xa3, 0x9d, 0x06, 0x8b, 0x5d, 0xee,
        0x5d, 0x6e, 0xf5, 0x78, 0x8c, 0xbb, 0x2c, 0x0b, 0x6d, 0x23, 0xea, 0xd8, 0x4f, 0xcc, 0x17,
        0x17, 0x8c,
    ],
    // YR2 (Let's Encrypt RSA) intermediate
    [
        0x9d, 0x63, 0x7b, 0x3d, 0x27, 0xa9, 0xe5, 0x70, 0xd0, 0x76, 0x07, 0xb9, 0xcc, 0xad, 0xb8,
        0x0a, 0x70, 0x91, 0x5c, 0x7a, 0xf7, 0x2a, 0xfc, 0xe1, 0x28, 0x41, 0xb1, 0xb1, 0xda, 0x82,
        0x5f, 0xd1,
    ],
    // YR3 (Let's Encrypt RSA, backup) intermediate
    [
        0x51, 0xaa, 0xa8, 0x7d, 0x98, 0x4b, 0x55, 0x9a, 0xc6, 0x9e, 0x92, 0x9f, 0x88, 0x8a, 0x02,
        0x2d, 0x83, 0x2e, 0x08, 0x9f, 0xf4, 0xdb, 0xa0, 0xa4, 0x12, 0xb5, 0x10, 0x1b, 0xca, 0x4b,
        0xc7, 0x99,
    ],
];

/// Pre-resolve api.github.com before Landlock denies reads.
pub(crate) fn pre_resolve_api() -> Result<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<SocketAddr> = "api.github.com:443"
        .to_socket_addrs()
        .context("Failed to resolve api.github.com")?
        .collect();
    if addrs.is_empty() {
        bail!("api.github.com did not resolve to any addresses");
    }
    Ok(addrs)
}

/// Restrict this HTTP client to api.github.com DNS resolution.
/// This reduces accidental egress through `ureq`, but it is not a substitute
/// for syscall-level network confinement.
#[derive(Debug)]
struct PinnedResolver {
    addrs: Vec<SocketAddr>,
}

/// Standard `WebPKI` validation, plus: the chain that validates must contain a
/// pinned key.
#[derive(Debug)]
struct PinnedCertVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    roots: Arc<rustls::RootCertStore>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
    pins: Vec<[u8; 32]>,
}

impl PinnedCertVerifier {
    fn new(roots: rustls::RootCertStore, pins: &[[u8; 32]]) -> Result<Self> {
        let roots = Arc::new(roots);
        let provider = crate::tls::provider();
        let algorithms = provider.signature_verification_algorithms;
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::clone(&roots),
            provider,
        )
        .build()
        .context("Failed to build WebPKI verifier")?;
        Ok(Self {
            inner,
            roots,
            algorithms,
            pins: pins.to_vec(),
        })
    }
}

/// Whether a certification path that `webpki` has already validated goes
/// through a pinned key: the leaf, an intermediate, or the trust anchor.
///
/// This must not look at the certificates the server sent. Those may include
/// ones that have nothing to do with the leaf, and appending a public copy of a
/// pinned certificate costs an attacker nothing.
fn path_is_pinned(path: &webpki::VerifiedPath<'_>, pins: &[[u8; 32]]) -> bool {
    let pinned = |spki: &[u8]| pins.contains(&Sha256::digest(spki).into());
    pinned(&path.end_entity().subject_public_key_info())
        || path
            .intermediate_certificates()
            .any(|cert| pinned(&cert.subject_public_key_info()))
        || pinned(&der_sequence(&path.anchor().subject_public_key_info))
}

/// Trust anchors store the contents of `SubjectPublicKeyInfo`; pins are over the
/// whole DER element, so put its header back.
fn der_sequence(contents: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    if let Ok(short) = u8::try_from(contents.len())
        && short < 0x80
    {
        out.push(short);
    } else {
        let len = contents.len().to_be_bytes();
        let len = &len[len.iter().take_while(|&&b| b == 0).count()..];
        out.push(0x80 | u8::try_from(len.len()).unwrap_or(0x7f));
        out.extend_from_slice(len);
    }
    out.extend_from_slice(contents);
    out
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        // Search again for a valid path that goes through a pin. Several paths
        // can validate, e.g. through a cross-signed root.
        webpki::EndEntityCert::try_from(end_entity)
            .and_then(|cert| {
                cert.verify_for_usage(
                    self.algorithms.all,
                    &self.roots.roots,
                    intermediates,
                    now,
                    webpki::KeyUsage::server_auth(),
                    None,
                    Some(&|path| {
                        path_is_pinned(path, &self.pins)
                            .then_some(())
                            .ok_or(webpki::Error::UnknownIssuer)
                    }),
                )
                .map(|_| verified)
            })
            .map_err(|_| {
                rustls::Error::General(format!(
                    "certificate chain for {server_name:?} did not match pinned SPKI set"
                ))
            })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

impl Resolver for PinnedResolver {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        if uri.host() != Some("api.github.com") {
            return Err(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("DNS denied: only api.github.com is allowed, got {uri}"),
            )));
        }
        let mut resolved = self.empty();
        for addr in &self.addrs {
            // Fixed-capacity array: `push` would panic past its limit.
            if resolved.try_push(*addr).is_err() {
                break;
            }
        }
        Ok(resolved)
    }
}

/// Agent for downloading release assets from github.com and its CDN: normal DNS,
/// same SPKI pins as the API client.
pub(crate) fn create_github_download_agent(timeout: Duration) -> Result<ureq::Agent> {
    Ok(pinned_agent(
        create_github_pinned_tls_config()?,
        DefaultResolver::default(),
        timeout,
        MAX_REDIRECTS,
    ))
}

/// Create a pinned TLS configuration for GitHub API/releases.
/// This applies SPKI pinning and strips proxy environment variables.
fn create_github_pinned_tls_config() -> Result<Arc<rustls::ClientConfig>> {
    // Strip proxy env vars to prevent MITM via environment manipulation.
    for var in &[
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        // SAFETY: called from single-threaded subprocess context (proxy or
        // self-check), before any concurrent work begins.
        #[allow(unsafe_code)]
        unsafe {
            std::env::remove_var(var);
        }
    }

    let root_store: rustls::RootCertStore =
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let verifier = PinnedCertVerifier::new(root_store, PINNED_SPKI_HASHES)?;
    let tls_config = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .context("Failed to select TLS versions")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();

    Ok(Arc::new(tls_config))
}

// ─── Client ──────────────────────────────────────────────────────────────────

type Response = ureq::http::Response<ureq::Body>;

/// Why a request produced no 2xx response.
enum CallError {
    /// GitHub answered with a non-2xx status. The response is kept because its
    /// headers and body distinguish rate limiting from bad credentials.
    Status(u16, Box<Response>),
    /// No usable response: DNS, TCP, TLS or pin mismatch, timeout, redirects.
    Transport(ureq::Error),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status(code, _) => write!(f, "status code {code}"),
            Self::Transport(e) => write!(f, "{e}"),
        }
    }
}

/// Where a redirect leads, if that is still the API. The token goes with it, so
/// any other address is refused.
fn redirect_target(status: u16, resp: &Response) -> Option<String> {
    if !matches!(status, 301 | 302 | 307 | 308) {
        return None;
    }
    let location = header(resp, "location")?;
    if location.starts_with('/') && !location.starts_with("//") {
        return Some(api_url(&location[1..]));
    }
    location.starts_with(&api_url("")).then_some(location)
}

fn header(resp: &Response, name: &str) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

/// What a GET established for the rest of the run.
#[derive(Clone)]
enum Answer {
    Found(Arc<str>),
    Missing,
}

/// One URL's cache slot. Its lock is held while the request is in flight, so
/// workers that want the same URL wait for one request instead of sending more.
type Slot = Arc<Mutex<Option<std::result::Result<Answer, Failure>>>>;

/// Redirects followed for one request. GitHub sends one for a renamed repository.
const MAX_REDIRECTS: u32 = 5;

/// How often a request is repeated after a failure that may be temporary.
const MAX_RETRIES: u32 = 2;
const RETRY_BACKOFF: Duration = Duration::from_millis(if cfg!(test) { 10 } else { 500 });

/// Bodies above this size are not kept. The URLs that are asked for twice
/// (commits, tags, repositories) answer with far less.
const MAX_CACHED_BODY_BYTES: usize = 256 * 1024;

const MAX_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;
/// Comparisons embed the diffs of up to 300 files.
const MAX_COMPARE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ATTESTATION_BYTES: u64 = 4 * 1024 * 1024;

/// Summaries kept per comparison, and the longest one kept. Commit subjects are
/// written by the upstream author and have no length limit of their own.
const MAX_COMPARE_SUMMARIES: usize = 10;
const MAX_SUMMARY_BYTES: usize = 200;

/// A tag may point to another tag. Real ones do so once at most.
const MAX_TAG_DEPTH: usize = 5;

/// The most requests a single [`Api`] call can make: a tag ref plus
/// [`MAX_TAG_DEPTH`] tag objects.
pub(crate) const MAX_REQUESTS_PER_CALL: u32 = 6;

pub(crate) struct Client {
    agent: ureq::Agent,
    /// `SecureToken` unmasks into a buffer it owns, so workers take turns.
    token: Mutex<SecureToken>,
    call_count: Arc<AtomicU32>,
    max_calls: u32,
    timeout: Duration,
    cache: Mutex<HashMap<String, Slot>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Default per-request network timeout in seconds, used when the caller does
/// not pass `--timeout`.
pub(crate) const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;

/// Result of a lightweight connectivity probe against the GitHub API,
/// used by `hasp doctor`.
pub(crate) struct Probe {
    /// HTTP status code returned by `GET /rate_limit`.
    pub(crate) status: u16,
    /// Value of the response `Date` header (server clock), if present.
    pub(crate) server_date: Option<String>,
    /// Value of the `X-RateLimit-Remaining` header, if present.
    pub(crate) rate_remaining: Option<String>,
}

#[allow(clippy::same_name_method)]
impl Client {
    /// Hit the free `/rate_limit` endpoint to confirm the network path works
    /// and the token is accepted. Returns the HTTP status plus the server
    /// `Date` and rate-limit headers. Does not consume the call budget.
    pub(crate) fn probe(&self) -> Result<Probe> {
        let url = api_url("rate_limit");
        match self.send(&url, self.timeout) {
            Ok(resp) => {
                let probe = Probe {
                    status: resp.status().as_u16(),
                    server_date: header(&resp, "Date"),
                    rate_remaining: header(&resp, "X-RateLimit-Remaining"),
                };
                // Drain the body so the connection can be reused.
                let _ = read_body(resp, MAX_ERROR_BODY_BYTES);
                Ok(probe)
            }
            Err(CallError::Status(status, resp)) => Ok(Probe {
                status,
                server_date: header(&resp, "Date"),
                rate_remaining: None,
            }),
            Err(e) => bail!("GitHub API connectivity probe failed: {e}"),
        }
    }

    pub(crate) fn new_with_call_budget(
        token: SecureToken,
        resolved_addrs: &[SocketAddr],
        call_count: Arc<AtomicU32>,
        max_calls: u32,
        timeout_secs: u64,
    ) -> Result<Self> {
        if resolved_addrs.is_empty() {
            bail!("Cannot create GitHub client without pre-resolved addresses");
        }
        // Clamp to a sane floor; the CLI validates 1..=3600 but internal
        // callers pass a default, so never allow a zero (= no) timeout.
        let timeout = Duration::from_secs(timeout_secs.clamp(1, 3600));
        let agent = pinned_agent(
            create_github_pinned_tls_config()?,
            PinnedResolver {
                addrs: resolved_addrs.to_vec(),
            },
            timeout,
            // `fetch` follows them, so that each one is checked and counted.
            0,
        );
        Ok(Self::with_agent(
            agent, token, call_count, max_calls, timeout,
        ))
    }

    fn with_agent(
        agent: ureq::Agent,
        token: SecureToken,
        call_count: Arc<AtomicU32>,
        max_calls: u32,
        timeout: Duration,
    ) -> Self {
        Self {
            agent,
            token: Mutex::new(token),
            call_count,
            max_calls,
            timeout,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Check the token's OAuth scopes by calling the free `/rate_limit` endpoint.
    ///
    /// Returns a list of human-readable warnings for any write scopes that hasp
    /// does not need.  The `/rate_limit` endpoint is free (does not consume a
    /// rate-limit point) so this call is intentionally made outside the call
    /// budget.
    pub(crate) fn check_token_scopes(&self) -> Vec<String> {
        // Scopes that indicate the token has more access than hasp requires.
        // hasp only needs read access to repository contents.  Any *write*
        // scope widens the blast radius if the token leaks during a run.
        const WRITE_SCOPES: &[&str] = &[
            "repo", // full private-repo access (read + write)
            "write:packages",
            "delete:packages",
            "admin:org",
            "write:org",
            "admin:public_key",
            "write:public_key",
            "admin:repo_hook",
            "write:repo_hook",
            "admin:org_hook",
            "gist",
            "delete_repo",
            "write:discussion",
            "admin:enterprise",
            "admin:gpg_key",
            "write:gpg_key",
            "admin:ssh_signing_key",
            "write:ssh_signing_key",
            "workflow",
        ];

        let url = api_url("rate_limit");
        let Ok(resp) = self.send(&url, self.timeout) else {
            return Vec::new(); // silently skip on any error
        };

        // Save header before consuming the response body.
        let scopes_header = header(&resp, "X-OAuth-Scopes");

        // Consume the response body so the connection can be reused / closed.
        let _ = read_body(resp, MAX_ERROR_BODY_BYTES);

        let mut warnings = Vec::new();

        // Classic PATs and OAuth tokens expose `X-OAuth-Scopes`.
        // Fine-grained PATs and GITHUB_TOKEN do not set this header at all —
        // their permissions are governed by the token itself, not OAuth scopes,
        // so there is nothing to check here for those token types.
        if let Some(scopes_header) = &scopes_header {
            if scopes_header.is_empty() {
                return warnings;
            }

            let scopes: Vec<&str> = scopes_header
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();

            let excess: Vec<&str> = scopes
                .iter()
                .copied()
                .filter(|scope| WRITE_SCOPES.iter().any(|w| scope == w))
                .collect();

            if !excess.is_empty() {
                warnings.push(format!(
                    "GITHUB_TOKEN has write scope(s) that hasp does not need: {}",
                    excess.join(", "),
                ));
                warnings.push(
                    "hasp only requires read access to repository contents. \
                     Consider using a fine-grained PAT with minimal permissions."
                        .to_string(),
                );
            }
        }

        warnings
    }

    /// Take one call from the budget. Exact under concurrency: the counter
    /// never passes the limit.
    fn consume_call_budget(&self) -> Result<()> {
        self.call_count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                (used < self.max_calls).then_some(used + 1)
            })
            .map(|_| ())
            .map_err(|_| format!("limit is {} calls", self.max_calls))
            .context(Failure::Budget)
    }

    /// GET `url`, answering repeats from this run's cache. `missing` lists the
    /// statuses that mean "there is no such thing" and give `None`.
    ///
    /// Failures are remembered too: they have already been retried, and every
    /// ref that depends on the same URL should get the same verdict.
    #[allow(clippy::significant_drop_tightening)] // the slot stays locked during the request
    fn get(&self, url: &str, missing: &[u16], limit: u64) -> Result<Option<Arc<str>>> {
        let slot = Arc::clone(lock(&self.cache).entry(url.to_string()).or_default());
        let mut slot = lock(&slot);
        let answer = match &*slot {
            Some(Ok(answer)) => answer.clone(),
            Some(Err(failure)) => bail!("{failure}"),
            None => match self.fetch(url, missing, limit) {
                Ok(answer) => {
                    if !matches!(&answer, Answer::Found(body) if body.len() > MAX_CACHED_BODY_BYTES)
                    {
                        *slot = Some(Ok(answer.clone()));
                    }
                    answer
                }
                Err(err) => {
                    *slot = Some(Err(Failure::of(&err).unwrap_or(Failure::Unavailable)));
                    return Err(err);
                }
            },
        };
        Ok(match answer {
            Answer::Found(body) => Some(body),
            Answer::Missing => None,
        })
    }

    /// GET a document that has to exist.
    fn get_existing(&self, url: &str, limit: u64) -> Result<Arc<str>> {
        self.get(url, &[], limit)?.context(Failure::Unavailable)
    }

    /// Send a request, repeating it after temporary failures. All attempts and
    /// the waits between them share one `--timeout`.
    fn fetch(&self, url: &str, missing: &[u16], limit: u64) -> Result<Answer> {
        let deadline = Instant::now() + self.timeout;
        let mut backoff = RETRY_BACKOFF;
        let mut retries_left = MAX_RETRIES;
        let mut redirects_left = MAX_REDIRECTS;
        let mut url = url.to_string();
        loop {
            // GitHub counts every hop of a redirect against its rate limit too.
            self.consume_call_budget()?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            let failed = match self.send(&url, remaining).and_then(|resp| {
                let body = read_body(resp, limit).map_err(CallError::Transport)?;
                Ok(Answer::Found(body.into()))
            }) {
                Ok(answer) => return Ok(answer),
                Err(CallError::Status(status, resp)) if missing.contains(&status) => {
                    // Read the rest so the connection can be reused.
                    let _ = read_body(*resp, MAX_ERROR_BODY_BYTES);
                    return Ok(Answer::Missing);
                }
                Err(CallError::Status(status, resp)) => {
                    if let Some(next) = redirect_target(status, &resp)
                        && redirects_left > 0
                    {
                        let _ = read_body(*resp, MAX_ERROR_BODY_BYTES);
                        redirects_left -= 1;
                        url = next;
                        continue;
                    }
                    CallError::Status(status, resp).classify(&url)
                }
                Err(err) => err.classify(&url),
            };
            let wait = failed.retry_after.unwrap_or(backoff);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !failed.temporary || retries_left == 0 || wait >= remaining {
                return Err(failed.detail).context(failed.failure);
            }
            std::thread::sleep(wait);
            retries_left -= 1;
            backoff *= 3;
        }
    }

    /// Send one authenticated GET without touching the call budget.
    fn send(&self, url: &str, timeout: Duration) -> std::result::Result<Response, CallError> {
        let auth = lock(&self.token).with_unmasked(|plain| {
            let mut auth_header = format!("Bearer {plain}");
            let value = HeaderValue::from_str(&auth_header);
            scrub_string(&mut auth_header);
            value
        });
        let mut auth = auth.map_err(|e| CallError::Transport(ureq::Error::Http(e.into())))?;
        // Keeps the token out of any `Debug` output of the request.
        auth.set_sensitive(true);

        let resp = self
            .agent
            .get(url)
            .config()
            // Zero would mean "no timeout".
            .timeout_global(Some(timeout.max(Duration::from_millis(1))))
            .build()
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("User-Agent", concat!("hasp/", env!("CARGO_PKG_VERSION")))
            .header("Authorization", auth)
            .call()
            .map_err(CallError::Transport)?;
        if resp.status().is_success() {
            Ok(resp)
        } else {
            Err(CallError::Status(resp.status().as_u16(), Box::new(resp)))
        }
    }

    /// The object a tag finally points to, and when the tag itself was made if
    /// it is annotated. `None` when the tag does not exist.
    fn tag_target(
        &self,
        owner: &str,
        repo: &str,
        tag: &str,
    ) -> Result<Option<(String, Option<String>)>> {
        validate::component(owner)?;
        validate::component(repo)?;
        validate::git_ref(tag)?;
        let tag = validate::encode_ref(tag);
        let url = api_url(&format!("repos/{owner}/{repo}/git/ref/tags/{tag}"));
        let Some(body) = self.get(&url, &[404], MAX_RESPONSE_BYTES)? else {
            return Ok(None);
        };
        let mut object = parse_git_ref_target(&body).context(Failure::BadResponse)?;
        let mut created = None;
        for depth in 0..=MAX_TAG_DEPTH {
            if object.kind != "tag" {
                return Ok(Some((object.sha, created)));
            }
            if depth == MAX_TAG_DEPTH {
                break;
            }
            validate::sha(&object.sha)?;
            let url = api_url(&format!("repos/{owner}/{repo}/git/tags/{}", object.sha));
            let body = self.get_existing(&url, MAX_RESPONSE_BYTES)?;
            let info = parse_git_tag_info(&body).context(Failure::BadResponse)?;
            if depth == 0 {
                created = info.tagger_date;
            }
            object = info.object;
        }
        Err("tags nested too deeply").context(Failure::BadResponse)
    }
}

const MAX_ERROR_BODY_BYTES: u64 = 64 * 1024;

/// Read a body. One over `limit` is an error: a silently truncated body could
/// still parse, as a different document.
fn read_body(resp: Response, limit: u64) -> std::result::Result<String, ureq::Error> {
    resp.into_body()
        .into_with_config()
        .limit(limit)
        .read_to_string()
}

struct Failed {
    failure: Failure,
    detail: String,
    temporary: bool,
    retry_after: Option<Duration>,
}

impl CallError {
    fn classify(self, url: &str) -> Failed {
        let (status, resp) = match self {
            Self::Status(status, resp) => (status, resp),
            Self::Transport(err) => {
                let too_large = matches!(err, ureq::Error::BodyExceedsLimit(_));
                // Refusals by hasp's own resolver and certificate checks arrive
                // as I/O errors as well, and repeating those is pointless.
                let temporary = if let ureq::Error::Io(io) = &err {
                    !matches!(
                        io.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::InvalidData
                    )
                } else {
                    matches!(
                        err,
                        ureq::Error::ConnectionFailed | ureq::Error::Protocol(_)
                    )
                };
                return Failed {
                    failure: if too_large {
                        Failure::TooLarge
                    } else {
                        Failure::Unavailable
                    },
                    detail: format!("{url}: {err}"),
                    temporary,
                    retry_after: None,
                };
            }
        };
        let retry_after = header(&resp, "retry-after")
            .and_then(|value| value.trim().parse().ok())
            .map(Duration::from_secs);
        let quota_used_up = header(&resp, "x-ratelimit-remaining").as_deref() == Some("0");
        let body = read_body(*resp, MAX_ERROR_BODY_BYTES).unwrap_or_default();
        let failure = match status {
            401 => Failure::Auth,
            429 => Failure::RateLimited,
            403 if quota_used_up || retry_after.is_some() || body.contains("rate limit") => {
                Failure::RateLimited
            }
            403 => Failure::Forbidden,
            _ => Failure::Unavailable,
        };
        let excerpt: String = body.chars().take(200).collect();
        Failed {
            failure,
            detail: format!("{url}: status {status}: {}", excerpt.escape_debug()),
            // An exhausted hourly quota outlasts any wait worth making, unless
            // GitHub says how long to wait.
            temporary: status >= 500
                || retry_after.is_some()
                || (failure == Failure::RateLimited && !quota_used_up),
            retry_after,
        }
    }
}

impl Api for Client {
    fn get_commit_signals(&self, owner: &str, repo: &str, sha: &str) -> Result<CommitSignals> {
        validate::component(owner)?;
        validate::component(repo)?;
        validate::sha(sha)?;
        // `per_page` applies to the commit's file list, which is not needed.
        let url = api_url(&format!("repos/{owner}/{repo}/commits/{sha}?per_page=1"));
        // 404 when the repository has no such commit, and 422 ("No commit found
        // for SHA") for some 40-hex strings: both mean a phantom SHA.
        let Some(body) = self.get(&url, &[404, 422], MAX_RESPONSE_BYTES)? else {
            return Ok(CommitSignals::missing());
        };
        let doc = parse_json_doc(&body).context(Failure::BadResponse)?;
        let commit = yaml_field_cached(&doc, key_commit())
            .context("response has no commit")
            .context(Failure::BadResponse)?;
        let date = |who| {
            yaml_field_cached(commit, who)
                .and_then(|person| yaml_field_cached(person, key_date()))
                .and_then(Yaml::as_str)
        };
        Ok(CommitSignals {
            exists: true,
            signed: yaml_field_cached(commit, key_verification())
                .and_then(|v| yaml_field_cached(v, key_verified()))
                .and_then(Yaml::as_bool)
                .context("response has no verification result")
                .context(Failure::BadResponse)?,
            // GitHub sends both in the same UTC format, so the later date is
            // also the greater string.
            commit_date: date(key_author())
                .max(date(key_committer()))
                .map(str::to_string),
        })
    }

    fn resolve_tag(&self, owner: &str, repo: &str, tag: &str) -> Result<Option<String>> {
        Ok(self.tag_target(owner, repo, tag)?.map(|(sha, _)| sha))
    }

    /// Looks through the first 300 tags.
    fn find_tag_for_sha(&self, owner: &str, repo: &str, sha: &str) -> Option<String> {
        validate::component(owner).ok()?;
        validate::component(repo).ok()?;
        validate::sha(sha).ok()?;
        for page in 1..=3 {
            let url = api_url(&format!(
                "repos/{owner}/{repo}/tags?per_page=100&page={page}"
            ));
            let body = self.get_existing(&url, MAX_RESPONSE_BYTES).ok()?;
            let doc = parse_json_doc(&body).ok()?;
            if let Some(tag) = find_tag_in_parsed_list(&doc, sha) {
                return Some(tag);
            }
            if doc.as_vec()?.len() < 100 {
                break;
            }
        }
        None
    }

    fn get_repo_info(&self, owner: &str, repo: &str) -> Result<RepoInfo> {
        validate::component(owner)?;
        validate::component(repo)?;
        let url = api_url(&format!("repos/{owner}/{repo}"));
        let body = self.get_existing(&url, MAX_RESPONSE_BYTES)?;
        parse_repo_info(&body).context(Failure::BadResponse)
    }

    /// Uses the compare API: "behind" or "identical" means reachable.
    fn is_commit_reachable(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        default_branch: &str,
    ) -> Result<ReachabilityStatus> {
        validate::component(owner)?;
        validate::component(repo)?;
        validate::sha(sha)?;
        validate::git_ref(default_branch)?;
        let branch = validate::encode_ref(default_branch);
        let url = api_url(&format!(
            "repos/{owner}/{repo}/compare/{branch}...{sha}?per_page=1"
        ));
        let Some(body) = self.get(&url, &[404], MAX_COMPARE_BYTES)? else {
            return Ok(ReachabilityStatus::Unreachable);
        };
        let doc = parse_json_doc(&body).context(Failure::BadResponse)?;
        match yaml_field_cached(&doc, key_status())
            .and_then(Yaml::as_str)
            .and_then(CompareStatus::from_name)
            .context("response has no known status")
            .context(Failure::BadResponse)?
        {
            CompareStatus::Behind | CompareStatus::Identical => Ok(ReachabilityStatus::Reachable),
            CompareStatus::Ahead => Ok(ReachabilityStatus::Ahead),
            CompareStatus::Diverged => Ok(ReachabilityStatus::Diverged),
        }
    }

    fn get_tag_creation_date(&self, owner: &str, repo: &str, tag: &str) -> Result<Option<String>> {
        Ok(self
            .tag_target(owner, repo, tag)?
            .and_then(|(_, created)| created))
    }

    fn get_action_yml(
        &self,
        owner: &str,
        repo: &str,
        path: Option<&str>,
        sha: &str,
    ) -> Result<Option<String>> {
        validate::component(owner)?;
        validate::component(repo)?;
        validate::sha(sha)?;
        if let Some(path) = path {
            validate::action_path(path)?;
        }
        for name in ["action.yml", "action.yaml"] {
            let file = path.map_or_else(|| name.to_string(), |path| format!("{path}/{name}"));
            let url = api_url(&format!("repos/{owner}/{repo}/contents/{file}?ref={sha}"));
            if let Some(body) = self.get(&url, &[404], MAX_RESPONSE_BYTES)? {
                return parse_contents_body(&body)
                    .context(Failure::BadResponse)
                    .map(Some);
            }
        }
        // The runner also accepts a directory with just a Dockerfile, and runs
        // it as if this were its metadata.
        let file = path.map_or_else(|| "Dockerfile".into(), |path| format!("{path}/Dockerfile"));
        let url = api_url(&format!("repos/{owner}/{repo}/contents/{file}?ref={sha}"));
        let dockerfile = self.get(&url, &[404], MAX_RESPONSE_BYTES)?;
        Ok(dockerfile.map(|_| "runs:\n  using: docker\n  image: Dockerfile\n".to_string()))
    }

    fn compare_commits(
        &self,
        owner: &str,
        repo: &str,
        base: &str,
        head: &str,
    ) -> Result<CompareResult> {
        validate::component(owner)?;
        validate::component(repo)?;
        validate::sha(base)?;
        validate::sha(head)?;
        let url = api_url(&format!(
            "repos/{owner}/{repo}/compare/{base}...{head}?per_page={MAX_COMPARE_SUMMARIES}"
        ));
        let body = self.get_existing(&url, MAX_COMPARE_BYTES)?;
        let mut result = parse_compare_response(&body, MAX_COMPARE_SUMMARIES, MAX_SUMMARY_BYTES)
            .context(Failure::BadResponse)?;
        result.owner = owner.to_string();
        result.repo = repo.to_string();
        result.old_sha = base.to_string();
        result.new_sha = head.to_string();
        Ok(result)
    }

    fn get_attestation(&self, owner: &str, repo: &str, sha: &str) -> Result<Option<String>> {
        validate::component(owner)?;
        validate::component(repo)?;
        validate::sha(sha)?;
        // The endpoint looks attestations up by subject digest, and for a commit
        // that digest is its SHA-1. Without the prefix it finds nothing.
        let url = api_url(&format!(
            "repos/{owner}/{repo}/attestations/sha1:{sha}?per_page=100"
        ));
        Ok(self
            .get(&url, &[404], MAX_ATTESTATION_BYTES)?
            .map(|body| body.to_string()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::parallel::parallel_map;
    use super::super::testing::certs::{self, Key};
    use super::*;
    use rustls::pki_types::pem::PemObject as _;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn api_client_never_connects_to_another_host() {
        let agent = pinned_agent(
            create_github_pinned_tls_config().unwrap(),
            PinnedResolver {
                addrs: vec!["127.0.0.1:9".parse().unwrap()],
            },
            Duration::from_secs(5),
            0,
        );
        for url in [
            "https://evil.example/",
            "https://api.github.com.evil.example/",
        ] {
            let err = agent.get(url).call().unwrap_err().to_string();
            assert!(err.contains("DNS denied"), "{url}: {err}");
        }
    }

    // ── Pinning ──

    fn accepts(
        roots: rustls::RootCertStore,
        pins: &[[u8; 32]],
        host: &str,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> bool {
        PinnedCertVerifier::new(roots, pins)
            .unwrap()
            .verify_server_cert(
                &chain[0],
                &chain[1..],
                &ServerName::try_from(host.to_string()).unwrap(),
                &[],
                now,
            )
            .is_ok()
    }

    /// The chains these hosts served on 2026-12-23.
    #[test]
    fn accepts_the_chains_github_serves() {
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_798_000_000));
        for (host, pem) in [
            (
                "api.github.com",
                include_str!("../../tests/fixtures/tls/api.github.com.pem"),
            ),
            (
                "release-assets.githubusercontent.com",
                include_str!("../../tests/fixtures/tls/release-assets.githubusercontent.com.pem"),
            ),
        ] {
            let chain: Vec<_> = CertificateDer::pem_slice_iter(pem.as_bytes())
                .collect::<std::result::Result<_, _>>()
                .unwrap();
            let roots = || webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
            assert!(
                accepts(roots(), PINNED_SPKI_HASHES, host, &chain, now),
                "{host}"
            );
            assert!(!accepts(roots(), &[], host, &chain, now), "{host}, no pins");
        }
    }

    #[test]
    fn a_pin_counts_only_on_the_path_that_validates() {
        let host = "api.github.com";
        let (root, intermediate, leaf, unrelated) = (
            Key::new(false),
            Key::new(false),
            Key::new(false),
            Key::new(false),
        );
        let root_cert = certs::certificate("root", &root, "root", &root, &[certs::is_ca()]);
        let intermediate_cert =
            certs::certificate("mid", &intermediate, "root", &root, &[certs::is_ca()]);
        let leaf_cert =
            certs::certificate("leaf", &leaf, "mid", &intermediate, &[certs::san_dns(host)]);
        // A genuine certificate that has nothing to do with the leaf, which is
        // all an attacker needs to have of a pinned CA.
        let unrelated_cert =
            certs::certificate("other", &unrelated, "other", &unrelated, &[certs::is_ca()]);
        let chain = [leaf_cert, intermediate_cert, unrelated_cert].map(CertificateDer::from);
        let pin = |key: &Key| [Sha256::digest(key.spki()).into()];
        let accepts = |pins: &[[u8; 32]]| {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(root_cert.clone())).unwrap();
            accepts(roots, pins, host, &chain, UnixTime::now())
        };
        assert!(accepts(&pin(&leaf)), "leaf");
        assert!(accepts(&pin(&intermediate)), "intermediate");
        assert!(accepts(&pin(&root)), "trust anchor");
        assert!(!accepts(&pin(&unrelated)), "unrelated certificate");
    }

    // ── Requests ──

    struct Reply {
        status: u16,
        headers: &'static str,
        body: String,
    }

    fn reply(status: u16, body: impl Into<String>) -> Reply {
        Reply {
            status,
            headers: "",
            body: body.into(),
        }
    }

    /// An HTTP/1.1 server on loopback standing in for api.github.com.
    struct FakeGitHub {
        requests: Mutex<Vec<String>>,
        connections: AtomicUsize,
    }

    impl FakeGitHub {
        fn requests(&self) -> Vec<String> {
            lock(&self.requests).clone()
        }
    }

    /// `respond` gets the request path and how often it was requested before.
    fn start(
        max_calls: u32,
        timeout: Duration,
        respond: impl Fn(&str, usize) -> Reply + Send + Sync + 'static,
    ) -> (Client, Arc<FakeGitHub>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let github = Arc::new(FakeGitHub {
            requests: Mutex::new(Vec::new()),
            connections: AtomicUsize::new(0),
        });
        let (server, respond) = (Arc::clone(&github), Arc::new(respond));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                server.connections.fetch_add(1, Ordering::Relaxed);
                let (server, respond) = (Arc::clone(&server), Arc::clone(&respond));
                std::thread::spawn(move || serve(&stream.unwrap(), &server, &*respond));
            }
        });

        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .max_idle_connections_per_host(super::super::parallel::WORKERS)
            .build();
        let agent = ureq::Agent::with_parts(
            config,
            plain::Connector,
            PinnedResolver { addrs: vec![addr] },
        );
        let path = std::env::temp_dir().join(format!("hasp-client-test-{}", addr.port()));
        std::fs::write(&path, "token").unwrap();
        let token = SecureToken::from_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let count = Arc::new(AtomicU32::new(0));
        (
            Client::with_agent(agent, token, count, max_calls, timeout),
            github,
        )
    }

    fn serve(stream: &TcpStream, server: &FakeGitHub, respond: &dyn Fn(&str, usize) -> Reply) {
        let mut reader = BufReader::new(stream);
        loop {
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                if line == "\r\n" {
                    break;
                }
                lines.push(line);
            }
            let path = lines[0].split(' ').nth(1).unwrap().to_string();
            let earlier = {
                let mut requests = lock(&server.requests);
                let earlier = requests.iter().filter(|p| **p == path).count();
                requests.push(path.clone());
                earlier
            };
            let Reply {
                status,
                headers,
                body,
            } = respond(&path, earlier);
            // Chunked, so that a body the client does not read to its end keeps
            // the connection from being reused.
            let _ = (&*stream).write_all(
                format!(
                    "HTTP/1.1 {status} X\r\n{headers}Transfer-Encoding: chunked\r\n\r\n\
                     {:x}\r\n{body}\r\n0\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
        }
    }

    /// ureq refuses `https` URLs over a transport that is not TLS, so this one
    /// says it is.
    mod plain {
        use ureq::unversioned::transport::{
            Buffers, ConnectionDetails, NextTimeout, TcpConnector, Transport,
        };

        #[derive(Debug)]
        pub(super) struct Connector;

        #[derive(Debug)]
        pub(super) struct Plain(Box<dyn Transport>);

        impl ureq::unversioned::transport::Connector<()> for Connector {
            type Out = Plain;

            fn connect(
                &self,
                details: &ConnectionDetails<'_>,
                _chained: Option<()>,
            ) -> Result<Option<Plain>, ureq::Error> {
                let tcp = TcpConnector::default().connect(details, None::<()>)?;
                Ok(tcp.map(|t| Plain(t.boxed())))
            }
        }

        impl Transport for Plain {
            fn buffers(&mut self) -> &mut dyn Buffers {
                self.0.buffers()
            }
            fn transmit_output(
                &mut self,
                amount: usize,
                timeout: NextTimeout,
            ) -> Result<(), ureq::Error> {
                self.0.transmit_output(amount, timeout)
            }
            fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
                self.0.await_input(timeout)
            }
            fn is_open(&mut self) -> bool {
                self.0.is_open()
            }
            fn is_tls(&self) -> bool {
                true
            }
        }
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    const LONG: Duration = Duration::from_secs(10);

    fn commit(author: &str, committer: &str) -> String {
        format!(
            r#"{{"commit": {{"author": {{"date": "{author}"}}, "committer": {{"date": "{committer}"}},
                "verification": {{"verified": true}}}}}}"#
        )
    }

    fn failure<T: std::fmt::Debug>(result: Result<T>) -> Option<Failure> {
        Failure::of(&result.unwrap_err())
    }

    #[test]
    fn commit_date_is_the_later_of_the_two() {
        let (old, new) = ("2020-01-01T00:00:00Z", "2026-01-01T00:00:00Z");
        for (author, committer) in [(old, new), (new, old)] {
            let (client, _) = start(9, LONG, move |_, _| reply(200, commit(author, committer)));
            let signals = client.get_commit_signals("a", "b", SHA).unwrap();
            assert_eq!(signals.commit_date.as_deref(), Some(new));
        }
    }

    #[test]
    fn redirects_are_counted_and_stay_on_the_api() {
        let moved = |location: &'static str| Reply {
            status: 301,
            headers: location,
            body: "{}".into(),
        };
        // A renamed repository: found, for two calls.
        let (client, github) = start(9, LONG, move |url, _| match url {
            u if u.starts_with("/repos/") => {
                moved("location: https://api.github.com/repositories/1/commits/x\r\n")
            }
            _ => reply(200, commit("2024-01-01T00:00:00Z", "2024-01-01T00:00:00Z")),
        });
        assert!(client.get_commit_signals("a", "b", SHA).unwrap().exists);
        assert_eq!(github.requests()[1], "/repositories/1/commits/x");
        assert_eq!(client.call_count.load(Ordering::Relaxed), 2);

        // The hop does not fit the budget.
        let (client, github) = start(1, LONG, move |_, _| moved("location: /elsewhere\r\n"));
        assert_eq!(
            failure(client.get_commit_signals("a", "b", SHA)),
            Some(Failure::Budget)
        );
        assert_eq!(github.requests().len(), 1);

        // A loop ends, and no other host is ever asked.
        for (location, requests) in [
            ("location: /again\r\n", 1 + MAX_REDIRECTS as usize),
            ("location: https://evil.example/\r\n", 1),
            ("location: https://api.github.com.evil.example/\r\n", 1),
            ("location: https://api.github.com@evil.example/\r\n", 1),
            ("location: //evil.example/\r\n", 1),
            ("location: http://api.github.com/x\r\n", 1),
        ] {
            let (client, github) = start(99, LONG, move |_, _| moved(location));
            assert_eq!(
                failure(client.get_commit_signals("a", "b", SHA)),
                Some(Failure::Unavailable),
                "{location}"
            );
            assert_eq!(github.requests().len(), requests, "{location}");
        }
    }

    #[test]
    fn a_dockerfile_alone_is_an_action() {
        let (client, github) = start(9, LONG, |url, _| {
            if url.contains("/contents/tools/Dockerfile") {
                reply(200, "{}")
            } else {
                reply(404, "{}")
            }
        });
        let found = client.get_action_yml("a", "b", Some("tools"), SHA).unwrap();
        assert!(found.unwrap().contains("using: docker"), "a docker action");
        assert_eq!(client.get_action_yml("a", "b", None, SHA).unwrap(), None);
        assert_eq!(github.requests().len(), 6);
    }

    #[test]
    fn only_not_found_answers_mean_not_found() {
        for (status, headers, expected) in [
            (404, "", None),
            (422, "", None),
            (401, "", Some(Failure::Auth)),
            (403, "", Some(Failure::Forbidden)),
            (
                403,
                "x-ratelimit-remaining: 0\r\n",
                Some(Failure::RateLimited),
            ),
            (429, "", Some(Failure::RateLimited)),
            (500, "", Some(Failure::Unavailable)),
            (301, "", Some(Failure::Unavailable)),
        ] {
            let (client, _) = start(9, LONG, move |_, _| Reply {
                status,
                headers,
                body: "{}".into(),
            });
            match client.get_commit_signals("a", "b", SHA) {
                Ok(signals) => assert_eq!((signals.exists, expected), (false, None), "{status}"),
                Err(err) => assert_eq!(Failure::of(&err), expected, "{status}"),
            }
        }
    }

    #[test]
    fn temporary_failures_are_retried_within_the_budget() {
        let flaky = |fail_with: u16, times| {
            start(9, LONG, move |_, earlier| {
                if earlier < times {
                    reply(fail_with, "busy")
                } else {
                    reply(200, commit("2020-01-01T00:00:00Z", "2020-01-01T00:00:00Z"))
                }
            })
        };
        for status in [429, 502, 503] {
            let (client, github) = flaky(status, 2);
            assert!(client.get_commit_signals("a", "b", SHA).unwrap().exists);
            assert_eq!(github.requests().len(), 3, "{status}");
            assert_eq!(client.call_count.load(Ordering::Relaxed), 3);
        }
        let (client, github) = flaky(503, 3);
        assert_eq!(
            failure(client.get_commit_signals("a", "b", SHA)),
            Some(Failure::Unavailable)
        );
        assert_eq!(github.requests().len(), 3);
        // The same URL again gets the same verdict, not three more requests.
        client.get_commit_signals("a", "b", SHA).unwrap_err();
        assert_eq!(github.requests().len(), 3);
    }

    #[test]
    fn retry_after_is_honoured_only_when_it_fits_the_timeout() {
        let limited = |headers, timeout| {
            start(9, timeout, move |_, earlier| match earlier {
                0 => Reply {
                    status: 403,
                    headers,
                    body: "secondary rate limit".into(),
                },
                _ => reply(404, ""),
            })
        };
        let begun = Instant::now();
        let (client, _) = limited("retry-after: 1\r\n", LONG);
        assert!(!client.get_commit_signals("a", "b", SHA).unwrap().exists);
        assert!(begun.elapsed() >= Duration::from_secs(1));

        for headers in [
            "retry-after: 60\r\n",
            "retry-after: 18446744073709551615\r\n",
        ] {
            let begun = Instant::now();
            let (client, github) = limited(headers, LONG);
            assert_eq!(
                failure(client.get_commit_signals("a", "b", SHA)),
                Some(Failure::RateLimited)
            );
            assert_eq!(github.requests().len(), 1);
            assert!(begun.elapsed() < Duration::from_secs(5));
        }
    }

    #[test]
    fn the_timeout_covers_all_attempts() {
        let (client, _) = start(9, Duration::from_millis(400), |_, _| {
            std::thread::sleep(Duration::from_millis(300));
            reply(503, "")
        });
        let begun = Instant::now();
        client.get_commit_signals("a", "b", SHA).unwrap_err();
        assert!(begun.elapsed() < Duration::from_millis(900));
    }

    #[test]
    fn concurrent_questions_about_one_url_send_one_request() {
        let (client, github) = start(9, LONG, |_, _| {
            std::thread::sleep(Duration::from_millis(50));
            reply(200, r#"{"default_branch": "main"}"#)
        });
        let answers = parallel_map(&[(); 12], |()| client.get_repo_info("a", "b").unwrap());
        assert!(answers.iter().all(|info| info.default_branch == "main"));
        assert_eq!(github.requests().len(), 1);
    }

    #[test]
    fn the_call_budget_is_exact_under_concurrency() {
        let (client, github) = start(10, LONG, |_, _| reply(404, ""));
        let repos: Vec<String> = (0..40).map(|i| format!("r{i}")).collect();
        let answers = parallel_map(&repos, |repo| client.get_commit_signals("a", repo, SHA));
        let refused = answers
            .into_iter()
            .filter(
                |answer| matches!(answer, Err(err) if Failure::of(err) == Some(Failure::Budget)),
            )
            .count();
        assert_eq!((github.requests().len(), refused), (10, 30));
    }

    #[test]
    fn connections_are_reused_after_error_answers() {
        let (client, github) = start(20, LONG, |_, _| reply(404, "{}"));
        for i in 0..10 {
            let repo = format!("r{i}");
            client.get_commit_signals("a", &repo, SHA).unwrap();
        }
        assert_eq!(github.connections.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn refs_are_encoded_and_nested_tags_followed() {
        let tag = |kind: &str, sha: &str| {
            format!(
                r#"{{"object": {{"type": "{kind}", "sha": "{sha}"}}, "tagger": {{"date": "{sha}"}}}}"#
            )
        };
        let (outer, inner) = ("1".repeat(40), "2".repeat(40));
        let created = inner.clone();
        let (client, github) = start(20, LONG, move |path, _| {
            let body = if path.contains("/git/ref/tags/") {
                tag("tag", &outer)
            } else if path.ends_with(&outer) {
                tag("tag", &inner)
            } else if path.ends_with(&inner) {
                tag("commit", SHA)
            } else {
                r#"{"status": "behind"}"#.to_string()
            };
            reply(200, body)
        });
        assert_eq!(
            client.resolve_tag("a", "b", "x/v1+b").unwrap().as_deref(),
            Some(SHA)
        );
        // The date of the tag asked about, not of the one it points to. The fake
        // uses the SHA a tag points to as its date.
        assert_eq!(
            client.get_tag_creation_date("a", "b", "x/v1+b").unwrap(),
            Some(created)
        );
        assert_eq!(
            client
                .is_commit_reachable("a", "b", SHA, "unstable/v1")
                .unwrap(),
            ReachabilityStatus::Reachable
        );
        let requests = github.requests();
        assert_eq!(requests.len(), 4, "{requests:?}");
        assert_eq!(requests[0], "/repos/a/b/git/ref/tags/x/v1%2Bb");
        assert_eq!(
            requests[3],
            format!("/repos/a/b/compare/unstable/v1...{SHA}?per_page=1")
        );
    }

    #[test]
    fn a_ref_that_cannot_be_asked_about_sends_nothing() {
        let (client, github) = start(9, LONG, |_, _| reply(200, "{}"));
        for result in [
            client.resolve_tag("a", "b", "../../x"),
            client.resolve_tag("a", "..", "v1"),
            client.get_action_yml("a", "b", Some("../x"), SHA),
            client.get_attestation("a", "b", "HEAD"),
        ] {
            assert_eq!(failure(result), Some(Failure::InvalidName));
        }
        assert_eq!(github.requests().len(), 0);
    }

    #[test]
    fn an_answer_without_a_known_status_is_an_error() {
        for body in ["{}", r#"{"status": "sideways"}"#, "not json: ["] {
            let (client, _) = start(9, LONG, move |_, _| reply(200, body));
            assert_eq!(
                failure(client.is_commit_reachable("a", "b", SHA, "main")),
                Some(Failure::BadResponse),
                "{body}"
            );
        }
    }

    #[test]
    fn an_oversized_answer_is_an_error() {
        let (client, github) = start(9, LONG, |_, _| {
            reply(
                200,
                "x".repeat(usize::try_from(MAX_RESPONSE_BYTES).unwrap() + 1),
            )
        });
        assert_eq!(
            failure(client.get_repo_info("a", "b")),
            Some(Failure::TooLarge)
        );
        assert_eq!(github.requests().len(), 1);
    }

    #[test]
    fn attestations_are_looked_up_by_sha1_digest() {
        let (client, github) = start(9, LONG, |_, _| reply(200, r#"{"attestations": []}"#));
        client.get_attestation("a", "b", SHA).unwrap();
        assert_eq!(
            github.requests(),
            [format!("/repos/a/b/attestations/sha1:{SHA}?per_page=100")]
        );
    }
}
