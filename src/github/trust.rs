//! Who hasp believes about attestations. See the files in `data/trust/` for
//! where the certificates come from.

use super::der;
use super::x509::{Certificate, PublicKey, Purpose};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// One operator of Fulcio and the services that go with it.
pub(super) struct Authority {
    /// CAs for the certificates that sign attestations, up to their root.
    signing: Vec<Certificate>,
    /// Timestamp certificates and their CAs, up to their root. Kept apart from
    /// `signing`: GitHub has both below one root, and neither may do the
    /// other's job.
    timestamping: Vec<Certificate>,
    pub(super) logs: Vec<LogKey>,
}

/// A transparency log's key, and the ID entries refer to it by.
pub(super) struct LogKey {
    pub(super) id: [u8; 32],
    pub(super) key: PublicKey,
}

impl LogKey {
    /// From a DER `SubjectPublicKeyInfo`.
    pub(super) fn new(spki: &[u8]) -> Option<Self> {
        Some(Self {
            id: Sha256::digest(spki).into(),
            key: PublicKey::parse(&der::single(der::SEQUENCE, spki)?)?,
        })
    }
}

impl Authority {
    pub(super) const fn new(
        signing: Vec<Certificate>,
        timestamping: Vec<Certificate>,
        logs: Vec<LogKey>,
    ) -> Self {
        Self {
            signing,
            timestamping,
            logs,
        }
    }

    /// Whether one of this authority's CAs goes by the name that `leaf` gives as
    /// its issuer. That is a claim, which [`Self::issued`] checks.
    pub(super) fn is_named_by(&self, leaf: &Certificate) -> bool {
        self.signing.iter().any(|ca| ca.subject == leaf.issuer)
    }

    /// Whether this authority issued `leaf` for signing attestations, with every
    /// certificate up to the root valid at `time`.
    pub(super) fn issued(&self, leaf: &Certificate, time: i64) -> bool {
        leaf.allows(Purpose::CodeSigning) && has_path(leaf, &self.signing, time)
    }

    /// Whether a key that passes `signed` belongs to this authority's timestamp
    /// service at `time`.
    pub(super) fn timestamped(&self, time: i64, signed: impl Fn(&PublicKey) -> bool) -> bool {
        self.timestamping.iter().any(|cert| {
            cert.allows(Purpose::TimeStamping)
                && !cert.is_ca()
                && signed(&cert.key)
                && has_path(cert, &self.timestamping, time)
        })
    }
}

/// Follow issuers through `cas` to a self-signed one. All of `cas` is bundled
/// with hasp, so any root in it is trusted.
fn has_path(cert: &Certificate, cas: &[Certificate], time: i64) -> bool {
    /// GitHub's longest is leaf, l2, l1, root.
    const MAX_LENGTH: usize = 4;
    let mut frontier = vec![cert];
    for _ in 0..MAX_LENGTH {
        frontier.retain(|cert| cert.is_valid_at(time));
        // Rotation leaves several CAs with one name, so follow all of them.
        let issuers: Vec<&Certificate> = cas
            .iter()
            .filter(|ca| ca.is_valid_at(time) && frontier.iter().any(|c| c.is_issued_by(ca)))
            .collect();
        if issuers.iter().any(|ca| ca.is_self_issued()) {
            return true;
        }
        frontier = issuers;
    }
    false
}

/// Sigstore's public-good instance: signs attestations of public repositories.
pub(super) fn sigstore() -> &'static Authority {
    static AUTHORITY: OnceLock<Authority> = OnceLock::new();
    AUTHORITY.get_or_init(|| {
        let log = pem(include_str!("../../data/trust/sigstore_rekor.pem")).remove(0);
        Authority::new(
            certificates(include_str!("../../data/trust/sigstore_signing.pem")),
            certificates(include_str!("../../data/trust/sigstore_timestamping.pem")),
            vec![LogKey::new(&log).expect("bundled log key is valid")],
        )
    })
}

/// GitHub's own instance: signs release attestations, and those of private
/// repositories. It has no public log; its timestamps stand in for one.
pub(super) fn github() -> &'static Authority {
    static AUTHORITY: OnceLock<Authority> = OnceLock::new();
    AUTHORITY.get_or_init(|| {
        Authority::new(
            certificates(include_str!("../../data/trust/github_signing.pem")),
            certificates(include_str!("../../data/trust/github_timestamping.pem")),
            Vec::new(),
        )
    })
}

fn certificates(text: &str) -> Vec<Certificate> {
    pem(text)
        .iter()
        .map(|der| Certificate::parse(der).expect("bundled certificates are valid"))
        .collect()
}

/// The contents of every PEM block in `text`. The files are part of hasp, so
/// one that does not decode is a bug that the tests catch.
fn pem(text: &str) -> Vec<Vec<u8>> {
    let mut blocks = Vec::new();
    let mut lines = text.lines();
    while lines.any(|line| line.starts_with("-----BEGIN ")) {
        let encoded: String = lines
            .by_ref()
            .take_while(|line| !line.starts_with("-----END "))
            .collect();
        blocks.push(STANDARD.decode(encoded).expect("bundled PEM is valid"));
    }
    blocks
}

/// The single certificate in a PEM text that did not come with hasp.
pub(super) fn certificate_from_pem(text: &str) -> Option<Vec<u8>> {
    let body = text
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")?
        .strip_suffix("-----END CERTIFICATE-----")?;
    STANDARD
        .decode(body.split_whitespace().collect::<String>())
        .ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::testing::certs::{Key, certificate, is_ca, purpose, san_uri, valid};
    use super::*;

    /// 2026-12-23.
    const TODAY: i64 = 1_798_000_000;

    #[test]
    fn bundled_certificates_lead_to_their_roots() {
        for (authority, signing, timestamping) in [(sigstore(), 2, 2), (github(), 10, 10)] {
            assert_eq!(authority.signing.len(), signing);
            assert_eq!(authority.timestamping.len(), timestamping);
            for (cert, cas) in (authority.signing.iter().map(|c| (c, &authority.signing))).chain(
                authority
                    .timestamping
                    .iter()
                    .map(|c| (c, &authority.timestamping)),
            ) {
                // Each was in use at some time between 2023 and today.
                assert!(
                    (0..45).any(|month| has_path(cert, cas, TODAY - month * 30 * 86_400)),
                    "{} {}",
                    cert.issuer_name(),
                    cert.der.len()
                );
            }
            assert!(authority.timestamped(TODAY, |_| true), "in service");
        }
        assert_eq!(sigstore().logs.len(), 1);
    }

    #[test]
    fn a_path_needs_every_certificate_to_be_valid_and_genuine() {
        let (root, middle, leaf) = (Key::new(true), Key::new(true), Key::new(false));
        let parse = |der: Vec<u8>| Certificate::parse(&der).unwrap();
        let code_signing = purpose(&[Purpose::CodeSigning.oid()]);
        let root_cert = parse(certificate("root", &root, "root", &root, &[is_ca()]));
        let middle_cert = parse(valid(
            "201001000000Z",
            "221001000000Z",
            ("middle", &middle),
            ("root", &root),
            &[is_ca()],
        ));
        let leaf_cert = |issuer, key: &Key, extensions: &[Vec<u8>]| {
            parse(certificate("leaf", &leaf, issuer, key, extensions))
        };
        let good = leaf_cert("middle", &middle, &[code_signing.clone(), san_uri("u")]);
        let authority =
            Authority::new(vec![middle_cert.clone(), root_cert.clone()], vec![], vec![]);
        let (in_2021, in_2024) = (1_620_000_000, 1_720_000_000);

        assert!(authority.issued(&good, in_2021), "all valid");
        assert!(!authority.issued(&good, in_2024), "the middle one expired");
        assert!(
            !Authority::new(vec![middle_cert], vec![], vec![]).issued(&good, in_2021),
            "no root"
        );
        assert!(
            !authority.issued(&leaf_cert("middle", &root, &[code_signing]), in_2021),
            "wrong key"
        );
        assert!(
            !authority.issued(&leaf_cert("middle", &middle, &[san_uri("u")]), in_2021),
            "not for signing"
        );
        // The same certificates as timestampers do not make this a signer.
        let elsewhere = Authority::new(vec![], vec![root_cert], vec![]);
        assert!(!elsewhere.issued(&good, in_2021), "kept apart");
    }
}
