use crate::error::{Context, Result, bail};
use crate::token::{SecureToken, scrub_string};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest as _, Sha256};
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
use std::time::Duration;
use ureq::config::Config;
use ureq::http::{HeaderValue, Uri};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;
use yaml_rust2::Yaml;

use super::connector::pinned_agent;

use super::json::{
    api_url, find_tag_in_parsed_list, key_author, key_commit, key_committer, key_date, key_status,
    key_verification, key_verified, parse_compare_response, parse_contents_body,
    parse_git_ref_target, parse_git_tag_info, parse_json_doc, parse_repo_info, yaml_field_cached,
};

// ─── Result types ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepoInfo {
    pub(crate) default_branch: String,
    pub(crate) created_at: Option<String>,
    pub(crate) stargazers_count: Option<u64>,
    pub(crate) forks_count: Option<u64>,
}

impl RepoInfo {
    pub(super) fn fallback() -> Self {
        Self {
            default_branch: "main".to_string(),
            created_at: None,
            stargazers_count: None,
            forks_count: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompareResult {
    pub(crate) owner: String,
    pub(crate) repo: String,
    pub(crate) old_sha: String,
    pub(crate) new_sha: String,
    pub(crate) ahead_by: u32,
    pub(crate) files_changed: u32,
    pub(crate) commit_summaries: Vec<String>,
    pub(crate) html_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReachabilityStatus {
    /// Commit is an ancestor of the default branch
    Reachable,
    /// Commit is ahead of the default branch (e.g. unreleased, PR)
    Ahead,
    /// Commit history has diverged — possible orphaned fork commit
    Diverged,
    /// Commit not reachable at all (404 from compare API)
    Unreachable,
}

pub(crate) trait Api {
    fn verify_commit(&self, owner: &str, repo: &str, sha: &str) -> Result<bool>;
    fn resolve_tag(&self, owner: &str, repo: &str, tag: &str) -> Result<Option<String>>;
    fn find_tag_for_sha(&self, owner: &str, repo: &str, sha: &str) -> Option<String>;
    fn get_repo_info(&self, owner: &str, repo: &str) -> Result<RepoInfo>;
    fn is_commit_reachable(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        default_branch: &str,
    ) -> Result<ReachabilityStatus>;
    fn is_commit_signed(&self, owner: &str, repo: &str, sha: &str) -> Result<bool>;
    fn get_commit_date(&self, owner: &str, repo: &str, sha: &str) -> Result<Option<String>>;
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
    /// Fetch the raw attestation response body from GitHub for `{owner}/{repo}@{sha}`.
    /// Returns `Ok(None)` when no attestations exist (404). Called rarely — only
    /// when the SLSA audit is enabled — so it's acceptable to pay a full round-trip.
    ///
    /// Default impl returns `Ok(None)` so existing test mocks don't need updating.
    fn get_attestation(&self, _owner: &str, _repo: &str, _sha: &str) -> Result<Option<String>> {
        Ok(None)
    }

    /// Combined commit-existence + signing + authored-date lookup. The real
    /// `Client` impl hits `/commits/{sha}` once and parses all three fields
    /// from the same response. Default impl falls back to the existing trio
    /// of calls so test mocks keep working unchanged.
    fn get_commit_signals(&self, owner: &str, repo: &str, sha: &str) -> Result<CommitSignals> {
        let exists = self.verify_commit(owner, repo, sha)?;
        if !exists {
            return Ok(CommitSignals::missing());
        }
        let signed = self.is_commit_signed(owner, repo, sha)?;
        let authored_date = self.get_commit_date(owner, repo, sha)?;
        Ok(CommitSignals {
            exists,
            signed,
            authored_date,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommitSignals {
    pub(crate) exists: bool,
    pub(crate) signed: bool,
    pub(crate) authored_date: Option<String>,
}

impl CommitSignals {
    pub(crate) const fn missing() -> Self {
        Self {
            exists: false,
            signed: false,
            authored_date: None,
        }
    }
}

// ─── Internal types ──────────────────────────────────────────────────────────

#[derive(Clone)]
pub(super) struct CommitMetadata {
    pub(super) verified: bool,
    pub(super) authored_date: Option<String>,
}

#[derive(Clone)]
pub(super) struct AnnotatedTagInfo {
    pub(super) object_sha: String,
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

fn header(resp: &Response, name: &str) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

pub(crate) struct Client {
    agent: ureq::Agent,
    token: SecureToken,
    call_count: Option<Arc<AtomicU32>>,
    max_calls: u32,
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
        match self.send(&url) {
            Ok(resp) => {
                let probe = Probe {
                    status: resp.status().as_u16(),
                    server_date: header(&resp, "Date"),
                    rate_remaining: header(&resp, "X-RateLimit-Remaining"),
                };
                // Drain the body so the connection can be reused.
                let _ = Self::read_body(resp);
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
        Self::new_inner(
            token,
            resolved_addrs,
            Some(call_count),
            max_calls,
            timeout_secs,
        )
    }

    fn new_inner(
        token: SecureToken,
        resolved_addrs: &[SocketAddr],
        call_count: Option<Arc<AtomicU32>>,
        max_calls: u32,
        timeout_secs: u64,
    ) -> Result<Self> {
        if resolved_addrs.is_empty() {
            bail!("Cannot create GitHub client without pre-resolved addresses");
        }

        let tls_config = create_github_pinned_tls_config()?;

        // Clamp to a sane floor; the CLI validates 1..=3600 but internal
        // callers pass a default, so never allow a zero (= no) timeout.
        let timeout_secs = timeout_secs.clamp(1, 3600);
        let agent = pinned_agent(
            tls_config,
            PinnedResolver {
                addrs: resolved_addrs.to_vec(),
            },
            Duration::from_secs(timeout_secs),
        );

        Ok(Self {
            agent,
            token,
            call_count,
            max_calls,
        })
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
        let Ok(resp) = self.send(&url) else {
            return Vec::new(); // silently skip on any error
        };

        // Save header before consuming the response body.
        let scopes_header = header(&resp, "X-OAuth-Scopes");

        // Consume the response body so the connection can be reused / closed.
        let _ = Self::read_body(resp);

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

    fn consume_call_budget(&self) -> Result<()> {
        let Some(call_count) = &self.call_count else {
            return Ok(());
        };

        let previous = call_count.fetch_add(1, Ordering::Relaxed);
        if previous >= self.max_calls {
            bail!(
                "GitHub API call limit exceeded for this run (limit: {})",
                self.max_calls
            );
        }
        Ok(())
    }

    /// Send an authenticated GET that counts against the call budget.
    fn get(&self, url: &str) -> Result<std::result::Result<Response, CallError>> {
        self.consume_call_budget()?;
        Ok(self.send(url))
    }

    /// Send an authenticated GET without touching the call budget.
    fn send(&self, url: &str) -> std::result::Result<Response, CallError> {
        let auth = self.token.with_unmasked(|plain| {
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

    /// Read an API response body with a 2 MiB cap to prevent OOM from
    /// oversized or malicious responses. An oversized body is an error: a
    /// silently truncated one could still parse as a different document.
    fn read_body(resp: Response) -> Result<String> {
        const MAX_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;
        resp.into_body()
            .into_with_config()
            .limit(MAX_RESPONSE_BYTES)
            .read_to_string()
            .context("Failed to read GitHub API response body")
    }

    pub(crate) fn verify_commit(&self, owner: &str, repo: &str, sha: &str) -> Result<bool> {
        Ok(self.get_commit_metadata(owner, repo, sha)?.is_some())
    }

    /// Resolve a tag to the commit SHA it currently points to.
    pub(crate) fn resolve_tag(&self, owner: &str, repo: &str, tag: &str) -> Result<Option<String>> {
        let url = api_url(&format!("repos/{owner}/{repo}/git/ref/tags/{tag}"));

        let body = match self.get(&url)? {
            Ok(resp) => Self::read_body(resp)?,
            Err(CallError::Status(404, _)) => return Ok(None),
            Err(e) => bail!("GitHub API error resolving tag {tag}: {e}"),
        };

        let (obj_type, sha) = parse_git_ref_target(&body)?;

        // Annotated tags point to a tag object, not directly to a commit
        let commit_sha = if obj_type == "tag" {
            self.deref_annotated_tag(owner, repo, &sha)?
        } else {
            sha
        };

        Ok(Some(commit_sha))
    }

    /// Find which tag (if any) points to a given commit SHA.
    /// Fetches up to 3 pages of tags (300 total) — best-effort, not exhaustive.
    pub(crate) fn find_tag_for_sha(&self, owner: &str, repo: &str, sha: &str) -> Option<String> {
        for page in 1..=3 {
            let url = api_url(&format!(
                "repos/{owner}/{repo}/tags?per_page=100&page={page}"
            ));
            let body = match self.get(&url).ok()? {
                Ok(resp) => Self::read_body(resp).ok()?,
                Err(_) => return None,
            };
            let doc = parse_json_doc(&body).ok()?;
            let arr = doc.as_vec()?;
            let count = arr.len();
            if let Some(tag) = find_tag_in_parsed_list(&doc, sha) {
                return Some(tag);
            }
            // If we got fewer than 100 results, there are no more pages
            if count < 100 {
                break;
            }
        }
        None
    }

    fn get_repo_info(&self, owner: &str, repo: &str) -> Result<RepoInfo> {
        let url = api_url(&format!("repos/{owner}/{repo}"));
        let body = match self.get(&url)? {
            Ok(resp) => Self::read_body(resp)?,
            Err(e) => bail!("GitHub API error fetching repo info: {e}"),
        };
        parse_repo_info(&body)
    }

    /// Check whether a commit is reachable from the default branch.
    /// Uses the compare API: status "behind" or "identical" means reachable.
    fn is_commit_reachable(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        default_branch: &str,
    ) -> Result<ReachabilityStatus> {
        let url = api_url(&format!(
            "repos/{owner}/{repo}/compare/{default_branch}...{sha}"
        ));
        let body = match self.get(&url)? {
            Ok(resp) => Self::read_body(resp)?,
            Err(CallError::Status(404, _)) => return Ok(ReachabilityStatus::Unreachable),
            Err(e) => bail!("GitHub API error checking reachability: {e}"),
        };
        let doc = parse_json_doc(&body)?;
        let status = yaml_field_cached(&doc, key_status())
            .and_then(Yaml::as_str)
            .unwrap_or("unknown");
        match status {
            "behind" | "identical" => Ok(ReachabilityStatus::Reachable),
            "ahead" => Ok(ReachabilityStatus::Ahead),
            "diverged" => Ok(ReachabilityStatus::Diverged),
            _ => Ok(ReachabilityStatus::Unreachable),
        }
    }

    /// Check if a commit has a verified (signed) signature.
    fn is_commit_signed(&self, owner: &str, repo: &str, sha: &str) -> Result<bool> {
        Ok(self
            .get_commit_metadata(owner, repo, sha)?
            .is_some_and(|meta| meta.verified))
    }

    fn get_commit_date(&self, owner: &str, repo: &str, sha: &str) -> Result<Option<String>> {
        Ok(self
            .get_commit_metadata(owner, repo, sha)?
            .and_then(|meta| meta.authored_date))
    }

    fn deref_annotated_tag(&self, owner: &str, repo: &str, tag_sha: &str) -> Result<String> {
        Ok(self
            .get_annotated_tag_info(owner, repo, tag_sha)?
            .object_sha)
    }

    fn get_tag_creation_date(&self, owner: &str, repo: &str, tag: &str) -> Result<Option<String>> {
        let url = api_url(&format!("repos/{owner}/{repo}/git/ref/tags/{tag}"));
        let body = match self.get(&url)? {
            Ok(resp) => Self::read_body(resp)?,
            Err(CallError::Status(404, _)) => return Ok(None),
            Err(e) => bail!("GitHub API error resolving tag {tag}: {e}"),
        };

        let (obj_type, sha) = parse_git_ref_target(&body)?;
        if obj_type != "tag" {
            return Ok(None);
        }

        Ok(self.get_annotated_tag_info(owner, repo, &sha)?.tagger_date)
    }

    fn get_action_yml(
        &self,
        owner: &str,
        repo: &str,
        path: Option<&str>,
        sha: &str,
    ) -> Result<Option<String>> {
        for file_name in ["action.yml", "action.yaml"] {
            let full_path = path.map_or_else(
                || file_name.to_string(),
                |path| format!("{}/{file_name}", path.trim_matches('/')),
            );

            if let Some(contents) = self.fetch_contents_file(owner, repo, &full_path, sha)? {
                return Ok(Some(contents));
            }
        }

        Ok(None)
    }

    /// Fetch raw attestation envelope JSON from GitHub.
    /// Uses a higher body cap than the default (256 KiB) because SLSA bundles
    /// are multi-KB each and a repo may have several attestations per SHA.
    pub(crate) fn get_attestation(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
    ) -> Result<Option<String>> {
        const MAX_ATTESTATION_BYTES: u64 = 1024 * 1024;
        let url = api_url(&format!("repos/{owner}/{repo}/attestations/{sha}"));
        let resp = match self.get(&url)? {
            Ok(resp) => resp,
            Err(CallError::Status(404, _)) => return Ok(None),
            Err(e) => bail!("GitHub API error fetching attestation for {owner}/{repo}@{sha}: {e}"),
        };
        resp.into_body()
            .into_with_config()
            .limit(MAX_ATTESTATION_BYTES)
            .read_to_string()
            .context("Failed to read attestation response body")
            .map(Some)
    }

    fn get_commit_metadata(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
    ) -> Result<Option<CommitMetadata>> {
        let url = api_url(&format!("repos/{owner}/{repo}/commits/{sha}"));
        let body = match self.get(&url)? {
            Ok(resp) => Self::read_body(resp)?,
            // GitHub returns 404 when the repo exists but the SHA doesn't
            // match any commit, and 422 ("No commit found for SHA") for
            // 40-hex strings that aren't real commits. Treat both as
            // "phantom SHA" so the caller can report it cleanly instead of
            // hard-bailing on 422.
            Err(CallError::Status(404 | 422, _)) => return Ok(None),
            Err(CallError::Status(code @ (401 | 403), resp)) => {
                let remaining = header(&resp, "x-ratelimit-remaining");
                let body = Self::read_body(*resp).unwrap_or_default();
                if remaining.as_deref() == Some("0") || body.contains("rate limit") {
                    bail!("GitHub API rate limit exceeded ({code}) — try again later: {body}")
                }
                bail!("GitHub API authentication failed ({code}) — check your GITHUB_TOKEN: {body}")
            }
            Err(CallError::Status(429, resp)) => {
                let body = Self::read_body(*resp).unwrap_or_default();
                bail!("GitHub API rate limit exceeded (429) — try again later: {body}")
            }
            Err(e) => bail!("GitHub API error for {owner}/{repo}@{sha}: {e}"),
        };

        let doc = parse_json_doc(&body)?;
        Ok(Some(CommitMetadata {
            verified: yaml_field_cached(&doc, key_commit())
                .and_then(|c| yaml_field_cached(c, key_verification()))
                .and_then(|v| yaml_field_cached(v, key_verified()))
                .and_then(Yaml::as_bool)
                .unwrap_or(false),
            authored_date: yaml_field_cached(&doc, key_commit())
                .and_then(|c| yaml_field_cached(c, key_author()))
                .and_then(|a| yaml_field_cached(a, key_date()))
                .and_then(Yaml::as_str)
                .or_else(|| {
                    yaml_field_cached(&doc, key_commit())
                        .and_then(|c| yaml_field_cached(c, key_committer()))
                        .and_then(|c| yaml_field_cached(c, key_date()))
                        .and_then(Yaml::as_str)
                })
                .map(str::to_string),
        }))
    }

    fn get_annotated_tag_info(
        &self,
        owner: &str,
        repo: &str,
        tag_sha: &str,
    ) -> Result<AnnotatedTagInfo> {
        let url = api_url(&format!("repos/{owner}/{repo}/git/tags/{tag_sha}"));

        let body = match self.get(&url)? {
            Ok(resp) => Self::read_body(resp)?,
            Err(e) => bail!("GitHub API error dereferencing tag: {e}"),
        };

        parse_git_tag_info(&body)
    }

    fn fetch_contents_file(
        &self,
        owner: &str,
        repo: &str,
        path: &str,
        sha: &str,
    ) -> Result<Option<String>> {
        let url = api_url(&format!("repos/{owner}/{repo}/contents/{path}?ref={sha}"));

        let body = match self.get(&url)? {
            Ok(resp) => Self::read_body(resp)?,
            Err(CallError::Status(404, _)) => return Ok(None),
            Err(e) => bail!("GitHub API error fetching action metadata {path}: {e}"),
        };

        parse_contents_body(&body).map(Some)
    }

    fn compare_commits(
        &self,
        owner: &str,
        repo: &str,
        base: &str,
        head: &str,
    ) -> Result<CompareResult> {
        let url = api_url(&format!("repos/{owner}/{repo}/compare/{base}...{head}"));
        let body = match self.get(&url)? {
            Ok(resp) => Self::read_body(resp)?,
            Err(e) => bail!("GitHub API error comparing {owner}/{repo} {base}..{head}: {e}"),
        };
        let mut result = parse_compare_response(&body)?;
        result.owner = owner.to_string();
        result.repo = repo.to_string();
        result.old_sha = base.to_string();
        result.new_sha = head.to_string();
        Ok(result)
    }
}

fn validate_component(value: &str, label: &str) -> Result<()> {
    if value.is_empty() || value.len() > 100 {
        bail!("Invalid {label}: empty or too long");
    }
    if value.contains("..") {
        bail!("Invalid {label}: contains path traversal");
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        bail!("Invalid {label}: contains disallowed characters");
    }
    Ok(())
}

/// Validate a multi-segment action path (e.g. `"subdir/nested-action"`).
/// Matches the proxy-side `validate_action_path` logic.
fn validate_action_path(value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 200 {
        bail!("Invalid action path: expected 1..=200 characters");
    }
    if value.starts_with('/')
        || value.ends_with('/')
        || value.contains("..")
        || value.contains('\\')
    {
        bail!("Invalid action path: unsafe path syntax");
    }
    if !value.split('/').all(|segment| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    }) {
        bail!("Invalid action path: unexpected characters");
    }
    Ok(())
}

fn validate_sha_param(value: &str) -> Result<()> {
    if value.len() != 40
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("Invalid SHA: expected 40 lowercase hex characters");
    }
    Ok(())
}

impl Api for Client {
    fn verify_commit(&self, owner: &str, repo: &str, sha: &str) -> Result<bool> {
        validate_component(owner, "owner")?;
        validate_component(repo, "repo")?;
        validate_sha_param(sha)?;
        Self::verify_commit(self, owner, repo, sha)
    }

    fn resolve_tag(&self, owner: &str, repo: &str, tag: &str) -> Result<Option<String>> {
        validate_component(owner, "owner")?;
        validate_component(repo, "repo")?;
        validate_component(tag, "tag")?;
        Self::resolve_tag(self, owner, repo, tag)
    }

    fn find_tag_for_sha(&self, owner: &str, repo: &str, sha: &str) -> Option<String> {
        validate_component(owner, "owner").ok()?;
        validate_component(repo, "repo").ok()?;
        validate_sha_param(sha).ok()?;
        Self::find_tag_for_sha(self, owner, repo, sha)
    }

    fn get_repo_info(&self, owner: &str, repo: &str) -> Result<RepoInfo> {
        validate_component(owner, "owner")?;
        validate_component(repo, "repo")?;
        Self::get_repo_info(self, owner, repo)
    }

    fn is_commit_reachable(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        default_branch: &str,
    ) -> Result<ReachabilityStatus> {
        validate_component(owner, "owner")?;
        validate_component(repo, "repo")?;
        validate_sha_param(sha)?;
        validate_component(default_branch, "default_branch")?;
        Self::is_commit_reachable(self, owner, repo, sha, default_branch)
    }

    fn is_commit_signed(&self, owner: &str, repo: &str, sha: &str) -> Result<bool> {
        validate_component(owner, "owner")?;
        validate_component(repo, "repo")?;
        validate_sha_param(sha)?;
        Self::is_commit_signed(self, owner, repo, sha)
    }

    fn get_commit_date(&self, owner: &str, repo: &str, sha: &str) -> Result<Option<String>> {
        validate_component(owner, "owner")?;
        validate_component(repo, "repo")?;
        validate_sha_param(sha)?;
        Self::get_commit_date(self, owner, repo, sha)
    }

    fn get_tag_creation_date(&self, owner: &str, repo: &str, tag: &str) -> Result<Option<String>> {
        validate_component(owner, "owner")?;
        validate_component(repo, "repo")?;
        validate_component(tag, "tag")?;
        Self::get_tag_creation_date(self, owner, repo, tag)
    }

    fn get_action_yml(
        &self,
        owner: &str,
        repo: &str,
        path: Option<&str>,
        sha: &str,
    ) -> Result<Option<String>> {
        validate_component(owner, "owner")?;
        validate_component(repo, "repo")?;
        if let Some(p) = path {
            validate_action_path(p)?;
        }
        validate_sha_param(sha)?;
        Self::get_action_yml(self, owner, repo, path, sha)
    }

    fn compare_commits(
        &self,
        owner: &str,
        repo: &str,
        base: &str,
        head: &str,
    ) -> Result<CompareResult> {
        validate_component(owner, "owner")?;
        validate_component(repo, "repo")?;
        validate_sha_param(base)?;
        validate_sha_param(head)?;
        Self::compare_commits(self, owner, repo, base, head)
    }

    fn get_attestation(&self, owner: &str, repo: &str, sha: &str) -> Result<Option<String>> {
        validate_component(owner, "owner")?;
        validate_component(repo, "repo")?;
        validate_sha_param(sha)?;
        Self::get_attestation(self, owner, repo, sha)
    }

    /// One HTTP fetch against `/commits/{sha}` populates all three fields,
    /// replacing the 3 separate hits that the default trait impl would do.
    fn get_commit_signals(&self, owner: &str, repo: &str, sha: &str) -> Result<CommitSignals> {
        validate_component(owner, "owner")?;
        validate_component(repo, "repo")?;
        validate_sha_param(sha)?;
        let Some(meta) = Self::get_commit_metadata(self, owner, repo, sha)? else {
            return Ok(CommitSignals::missing());
        };
        Ok(CommitSignals {
            exists: true,
            signed: meta.verified,
            authored_date: meta.authored_date,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::testing::certs::{self, Key};
    use super::*;
    use rustls::pki_types::pem::PemObject as _;

    #[test]
    fn api_client_never_connects_to_another_host() {
        let agent = pinned_agent(
            create_github_pinned_tls_config().unwrap(),
            PinnedResolver {
                addrs: vec!["127.0.0.1:9".parse().unwrap()],
            },
            Duration::from_secs(5),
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
}
