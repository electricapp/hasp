//! An in-memory [`Api`] for tests, with failure injection.

use super::client::{
    Api, CommitSignals, CompareResult, CompareStatus, ReachabilityStatus, RepoInfo,
};
use super::failure::Failure;
use crate::error::{Error, Result};
use crate::scanner::{ActionRef, RefKind};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

pub(crate) struct FakeApi {
    pub(crate) signals: CommitSignals,
    pub(crate) repo: RepoInfo,
    pub(crate) reachability: ReachabilityStatus,
    /// Tag name to commit SHA.
    pub(crate) tags: HashMap<String, String>,
    pub(crate) tag_date: Option<String>,
    /// `owner/repo[/path]@sha` to file contents.
    pub(crate) action_ymls: HashMap<String, String>,
    pub(crate) attestation: Option<String>,
    pub(crate) summaries: Vec<String>,
    /// Calls that fail: a method name, optionally followed by a space and the
    /// repository.
    pub(crate) failing: Vec<(&'static str, Failure)>,
    /// Every call made, as `method owner/repo`.
    pub(crate) calls: Mutex<Vec<String>>,
}

impl Default for FakeApi {
    /// A healthy, old, signed commit on the default branch of a popular
    /// repository.
    fn default() -> Self {
        Self {
            signals: CommitSignals {
                exists: true,
                signed: true,
                commit_date: Some("2024-01-01T00:00:00Z".into()),
            },
            repo: RepoInfo {
                default_branch: "main".into(),
                created_at: Some("2019-01-01T00:00:00Z".into()),
                stargazers_count: Some(5000),
                forks_count: Some(900),
            },
            reachability: ReachabilityStatus::Reachable,
            tags: HashMap::new(),
            tag_date: None,
            action_ymls: HashMap::new(),
            attestation: None,
            summaries: Vec::new(),
            failing: Vec::new(),
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl FakeApi {
    fn call(&self, method: &str, owner: &str, repo: &str) -> Result<()> {
        let call = format!("{method} {owner}/{repo}");
        let failure = self
            .failing
            .iter()
            .find(|(pattern, _)| *pattern == method || *pattern == call)
            .map(|(_, failure)| *failure);
        self.calls.lock().expect("call log").push(call);
        failure.map_or(Ok(()), |f| Err(Error::new(f.message().to_string())))
    }

    pub(crate) fn count(&self, prefix: &str) -> usize {
        let calls = self.calls.lock().expect("call log");
        calls.iter().filter(|c| c.starts_with(prefix)).count()
    }
}

impl Api for FakeApi {
    fn get_commit_signals(&self, owner: &str, repo: &str, _sha: &str) -> Result<CommitSignals> {
        self.call("signals", owner, repo)?;
        Ok(self.signals.clone())
    }

    fn resolve_tag(&self, owner: &str, repo: &str, tag: &str) -> Result<Option<String>> {
        self.call("resolve", owner, repo)?;
        Ok(self.tags.get(tag).cloned())
    }

    fn find_tag_for_sha(&self, owner: &str, repo: &str, sha: &str) -> Option<String> {
        self.call("find_tag", owner, repo).ok()?;
        let mut names: Vec<_> = self.tags.iter().filter(|(_, s)| *s == sha).collect();
        names.sort();
        names.first().map(|(name, _)| (*name).clone())
    }

    fn get_repo_info(&self, owner: &str, repo: &str) -> Result<RepoInfo> {
        self.call("repo", owner, repo)?;
        Ok(self.repo.clone())
    }

    fn is_commit_reachable(
        &self,
        owner: &str,
        repo: &str,
        _sha: &str,
        _default_branch: &str,
    ) -> Result<ReachabilityStatus> {
        self.call("reachable", owner, repo)?;
        Ok(self.reachability)
    }

    fn get_tag_creation_date(&self, owner: &str, repo: &str, _tag: &str) -> Result<Option<String>> {
        self.call("tag_date", owner, repo)?;
        Ok(self.tag_date.clone())
    }

    fn get_action_yml(
        &self,
        owner: &str,
        repo: &str,
        path: Option<&str>,
        sha: &str,
    ) -> Result<Option<String>> {
        self.call("action_yml", owner, repo)?;
        let path = path.map_or_else(String::new, |p| format!("/{p}"));
        Ok(self
            .action_ymls
            .get(&format!("{owner}/{repo}{path}@{sha}"))
            .cloned())
    }

    fn compare_commits(
        &self,
        owner: &str,
        repo: &str,
        base: &str,
        head: &str,
    ) -> Result<CompareResult> {
        self.call("compare", owner, repo)?;
        Ok(CompareResult {
            owner: owner.into(),
            repo: repo.into(),
            old_sha: base.into(),
            new_sha: head.into(),
            status: CompareStatus::Ahead,
            ahead_by: 400,
            behind_by: 0,
            files_changed: 300,
            commit_summaries: self.summaries.clone(),
            html_url: "https://github.com/a/b/compare/x...y".into(),
        })
    }

    fn get_attestation(&self, owner: &str, repo: &str, _sha: &str) -> Result<Option<String>> {
        self.call("attestation", owner, repo)?;
        Ok(self.attestation.clone())
    }
}

/// A SHA-pinned `uses:` of `target` (`owner/repo[/path]`) in `file`.
pub(crate) fn pinned(target: &str, sha: &str, comment: Option<&str>) -> ActionRef {
    let mut parts = target.splitn(3, '/').map(str::to_string);
    ActionRef {
        file: PathBuf::from("workflow.yml"),
        owner: parts.next().expect("owner"),
        repo: parts.next().expect("repo"),
        path: parts.next(),
        ref_str: sha.into(),
        ref_kind: RefKind::FullSha,
        comment_version: comment.map(str::to_string),
    }
}

/// Just enough DER to build certificates that carry real signatures.
pub(crate) mod certs {
    use ring::rand::SystemRandom;
    use ring::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _,
    };

    const EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    const SAN: &[u8] = &[0x55, 0x1D, 0x11];
    const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
    const OIDC_ISSUER_V1: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01, 0x01];
    const OIDC_ISSUER_V2: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01, 0x08];

    pub(crate) fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match u8::try_from(value.len()) {
            Ok(len) if len < 0x80 => out.push(len),
            Ok(len) => out.extend_from_slice(&[0x81, len]),
            Err(_) => {
                let len = u16::try_from(value.len()).expect("test data is small");
                out.push(0x82);
                out.extend_from_slice(&len.to_be_bytes());
            }
        }
        out.extend_from_slice(value);
        out
    }

    pub(crate) fn seq(children: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, &children.concat())
    }

    /// An ECDSA key: P-256 for leaves, P-384 for Fulcio-like CAs.
    pub(crate) struct Key {
        pair: EcdsaKeyPair,
        p384: bool,
    }

    impl Key {
        pub(crate) fn new(p384: bool) -> Self {
            let rng = SystemRandom::new();
            let algorithm = if p384 {
                &ECDSA_P384_SHA384_ASN1_SIGNING
            } else {
                &ECDSA_P256_SHA256_ASN1_SIGNING
            };
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).expect("key generation");
            let pair =
                EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref(), &rng).expect("own pkcs8");
            Self { pair, p384 }
        }

        pub(crate) fn point(&self) -> Vec<u8> {
            self.pair.public_key().as_ref().to_vec()
        }

        pub(crate) fn sign(&self, message: &[u8]) -> Vec<u8> {
            let signature = self.pair.sign(&SystemRandom::new(), message);
            signature.expect("signing").as_ref().to_vec()
        }

        /// DER `SubjectPublicKeyInfo`.
        pub(crate) fn spki(&self) -> Vec<u8> {
            let curve: &[u8] = if self.p384 {
                &[0x2B, 0x81, 0x04, 0x00, 0x22]
            } else {
                &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
            };
            let algorithm = seq(&[&tlv(0x06, EC_PUBLIC_KEY), &tlv(0x06, curve)]);
            seq(&[&algorithm, &tlv(0x03, &[&[0], &*self.point()].concat())])
        }

        pub(crate) fn signature_algorithm(&self) -> Vec<u8> {
            let hash = if self.p384 { 0x03 } else { 0x02 };
            seq(&[&tlv(
                0x06,
                &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, hash],
            )])
        }
    }

    /// The contents of a `Name` with one common name.
    pub(crate) fn name(cn: &str) -> Vec<u8> {
        let attribute = seq(&[&tlv(0x06, &[0x55, 0x04, 0x03]), &tlv(0x0C, cn.as_bytes())]);
        tlv(0x31, &attribute)
    }

    pub(crate) fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let flag = if critical {
            tlv(0x01, &[0xFF])
        } else {
            Vec::new()
        };
        seq(&[&tlv(0x06, oid), &flag, &tlv(0x04, value)])
    }

    /// What the key is for, as OIDs.
    pub(crate) fn purpose(oids: &[&[u8]]) -> Vec<u8> {
        let oids: Vec<Vec<u8>> = oids.iter().map(|oid| tlv(0x06, oid)).collect();
        extension(&[0x55, 0x1D, 0x25], false, &tlv(0x30, &oids.concat()))
    }

    pub(crate) fn san_uri(uri: &str) -> Vec<u8> {
        extension(SAN, true, &seq(&[&tlv(0x86, uri.as_bytes())]))
    }

    pub(crate) fn san_email(address: &str) -> Vec<u8> {
        extension(SAN, true, &seq(&[&tlv(0x81, address.as_bytes())]))
    }

    pub(crate) fn san_dns(host: &str) -> Vec<u8> {
        extension(SAN, false, &seq(&[&tlv(0x82, host.as_bytes())]))
    }

    pub(crate) fn oidc_issuer(issuer: &str) -> Vec<u8> {
        extension(OIDC_ISSUER_V2, false, &tlv(0x0C, issuer.as_bytes()))
    }

    pub(crate) fn oidc_issuer_v1(issuer: &str) -> Vec<u8> {
        extension(OIDC_ISSUER_V1, false, issuer.as_bytes())
    }

    pub(crate) fn is_ca() -> Vec<u8> {
        extension(BASIC_CONSTRAINTS, true, &seq(&[&tlv(0x01, &[0xFF])]))
    }

    /// A v3 certificate for `key`, valid from 2020 to 2049.
    pub(crate) fn certificate(
        subject: &str,
        key: &Key,
        issuer: &str,
        issuer_key: &Key,
        extensions: &[Vec<u8>],
    ) -> Vec<u8> {
        let (from, to) = ("200101000000Z", "491231235959Z");
        valid(from, to, (subject, key), (issuer, issuer_key), extensions)
    }

    /// The same, with its validity.
    pub(crate) fn valid(
        from: &str,
        to: &str,
        (subject, key): (&str, &Key),
        (issuer, issuer_key): (&str, &Key),
        extensions: &[Vec<u8>],
    ) -> Vec<u8> {
        let validity = seq(&[&tlv(0x17, from.as_bytes()), &tlv(0x17, to.as_bytes())]);
        let tbs = seq(&[
            &tlv(0xA0, &tlv(0x02, &[2])),
            &tlv(0x02, &[1]),
            &issuer_key.signature_algorithm(),
            &tlv(0x30, &name(issuer)),
            &validity,
            &tlv(0x30, &name(subject)),
            &key.spki(),
            &tlv(0xA3, &tlv(0x30, &extensions.concat())),
        ]);
        let signature = [&[0], &*issuer_key.sign(&tbs)].concat();
        seq(&[
            &tbs,
            &issuer_key.signature_algorithm(),
            &tlv(0x03, &signature),
        ])
    }
}

/// Attestations signed by a stand-in for Sigstore.
pub(super) mod attest {
    use super::super::trust::{Authority, LogKey};
    use super::super::x509::Certificate;
    use super::certs::{Key, certificate, is_ca, purpose, valid};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    pub(in crate::github) struct Issuer {
        ca: Key,
        log: Key,
    }

    #[derive(Clone)]
    pub(in crate::github) struct Attestation {
        pub(in crate::github) payload: Vec<u8>,
        signature: Vec<u8>,
        certificate: Vec<u8>,
        /// JSON.
        pub(in crate::github) log_entry: Option<String>,
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
    }

    impl Issuer {
        const NAME: &str = "stand-in CA";
        /// Certificates are valid for ten minutes around this time.
        pub(in crate::github) const SIGNED: i64 = 1_750_000_000;

        pub(in crate::github) fn new() -> Self {
            Self {
                ca: Key::new(true),
                log: Key::new(false),
            }
        }

        pub(in crate::github) fn authority(&self) -> Authority {
            let root = certificate(Self::NAME, &self.ca, Self::NAME, &self.ca, &[is_ca()]);
            Authority::new(
                vec![Certificate::parse(&root).expect("own certificate")],
                Vec::new(),
                vec![LogKey::new(&self.log.spki()).expect("own key")],
            )
        }

        /// `statement`, signed by a leaf with these extensions and logged.
        pub(in crate::github) fn attest(
            &self,
            statement: &str,
            extensions: &[Vec<u8>],
        ) -> Attestation {
            let leaf = Key::new(false);
            let code_signing = purpose(&[&[0x2B, 6, 1, 5, 5, 7, 3, 3]]);
            let payload_type = "application/vnd.in-toto+json";
            let signed = format!(
                "DSSEv1 {} {payload_type} {} {statement}",
                payload_type.len(),
                statement.len()
            );
            let mut attestation = Attestation {
                payload: statement.as_bytes().to_vec(),
                signature: leaf.sign(signed.as_bytes()),
                certificate: valid(
                    "250615150500Z",
                    "250615151500Z",
                    ("leaf", &leaf),
                    (Self::NAME, &self.ca),
                    &[extensions, &[code_signing]].concat(),
                ),
                log_entry: None,
            };
            attestation.log_entry = Some(self.log(&attestation, Self::SIGNED));
            attestation
        }

        /// A log entry for `attestation` made at `time`.
        pub(in crate::github) fn log(&self, attestation: &Attestation, time: i64) -> String {
            let pem = format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                STANDARD.encode(&attestation.certificate)
            );
            let body = STANDARD.encode(format!(
                r#"{{"apiVersion":"0.0.1","kind":"dsse","spec":{{"payloadHash":{{"algorithm":"sha256","value":"{}"}},"signatures":[{{"signature":"{}","verifier":"{}"}}]}}}}"#,
                hex(&Sha256::digest(&attestation.payload)),
                STANDARD.encode(&attestation.signature),
                STANDARD.encode(pem)
            ));
            let id = Sha256::digest(self.log.spki());
            let signed = format!(
                r#"{{"body":"{body}","integratedTime":{time},"logID":"{}","logIndex":7}}"#,
                hex(&id)
            );
            format!(
                r#"{{"logIndex": "7", "logId": {{"keyId": "{}"}}, "integratedTime": "{time}",
                    "inclusionPromise": {{"signedEntryTimestamp": "{}"}},
                    "canonicalizedBody": "{body}"}}"#,
                STANDARD.encode(id),
                STANDARD.encode(self.log.sign(signed.as_bytes()))
            )
        }
    }

    impl Attestation {
        /// What GitHub would answer if this was the only one.
        pub(in crate::github) fn listing(&self) -> String {
            format!(
                r#"{{"attestations": [{{"bundle": {{
                    "dsseEnvelope": {{
                        "payloadType": "application/vnd.in-toto+json",
                        "payload": "{}",
                        "signatures": [{{"sig": "{}"}}]
                    }},
                    "verificationMaterial": {{
                        "certificate": {{"rawBytes": "{}"}},
                        "tlogEntries": [{}]
                    }}
                }}}}]}}"#,
                STANDARD.encode(&self.payload),
                STANDARD.encode(&self.signature),
                STANDARD.encode(&self.certificate),
                self.log_entry.as_deref().unwrap_or_default()
            )
        }
    }
}
