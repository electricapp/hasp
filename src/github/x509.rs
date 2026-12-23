//! X.509 certificates, as far as Sigstore uses them: ECDSA keys, and the few
//! extensions that say what a certificate is for and who it was issued to.

use super::der::{self, Element, Reader, context};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA384_ASN1, ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1,
    UnparsedPublicKey, VerificationAlgorithm,
};

const EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];

const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
/// Fulcio: whose login the certificate was issued on. The older one holds the
/// bare string, the newer one a DER string.
const OIDC_ISSUER_V1: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01, 0x01];
const OIDC_ISSUER_V2: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01, 0x08];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Curve {
    P256,
    P384,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    /// From an `ecdsa-with-…` algorithm identifier.
    pub(super) fn of_signature(algorithm: &Element<'_>) -> Option<Self> {
        match Reader::new(algorithm.value).expect(der::OID)?.value {
            ECDSA_WITH_SHA256 => Some(Self::Sha256),
            ECDSA_WITH_SHA384 => Some(Self::Sha384),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PublicKey {
    pub(super) curve: Curve,
    /// Uncompressed SEC1 point.
    point: Vec<u8>,
}

impl PublicKey {
    /// From a DER `SubjectPublicKeyInfo`.
    pub(super) fn parse(spki: &Element<'_>) -> Option<Self> {
        let mut parts = Reader::new(spki.value);
        let mut algorithm = Reader::new(parts.expect(der::SEQUENCE)?.value);
        if algorithm.expect(der::OID)?.value != EC_PUBLIC_KEY {
            return None;
        }
        let (curve, length) = match algorithm.expect(der::OID)?.value {
            P256 => (Curve::P256, 65),
            P384 => (Curve::P384, 97),
            _ => return None,
        };
        let point = der::bit_string(&parts.expect(der::BIT_STRING)?)?;
        (point.len() == length && point[0] == 0x04).then(|| Self {
            curve,
            point: point.to_vec(),
        })
    }

    pub(super) fn verify(&self, hash: Hash, message: &[u8], signature: &[u8]) -> bool {
        let algorithm: &dyn VerificationAlgorithm = match (self.curve, hash) {
            (Curve::P256, Hash::Sha256) => &ECDSA_P256_SHA256_ASN1,
            (Curve::P256, Hash::Sha384) => &ECDSA_P256_SHA384_ASN1,
            (Curve::P384, Hash::Sha256) => &ECDSA_P384_SHA256_ASN1,
            (Curve::P384, Hash::Sha384) => &ECDSA_P384_SHA384_ASN1,
        };
        UnparsedPublicKey::new(algorithm, &self.point)
            .verify(message, signature)
            .is_ok()
    }
}

/// What a certificate's key may be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Purpose {
    CodeSigning,
    TimeStamping,
}

impl Purpose {
    pub(super) const fn oid(self) -> &'static [u8] {
        match self {
            Self::CodeSigning => &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03],
            Self::TimeStamping => &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08],
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Certificate {
    pub(super) der: Vec<u8>,
    /// The part of `der` that the issuer signed.
    signed: Vec<u8>,
    signature: Vec<u8>,
    signature_hash: Hash,
    /// Names are compared as encoded, so they stay in DER.
    pub(super) issuer: Vec<u8>,
    pub(super) subject: Vec<u8>,
    pub(super) not_before: i64,
    not_after: i64,
    pub(super) key: PublicKey,
    is_ca: bool,
    extended_key_usage: Vec<Vec<u8>>,
    /// The first URI among the alternative names.
    pub(super) subject_uri: Option<String>,
    pub(super) oidc_issuer: Option<String>,
}

impl Certificate {
    pub(super) fn parse(der: &[u8]) -> Option<Self> {
        let mut parts = Reader::new(der::single(der::SEQUENCE, der)?.value);
        let signed = parts.expect(der::SEQUENCE)?;
        let algorithm = parts.expect(der::SEQUENCE)?;
        let signature = der::bit_string(&parts.expect(der::BIT_STRING)?)?;

        let mut fields = Reader::new(signed.value);
        fields.expect(context(0))?; // version; only v3 has extensions
        fields.expect(der::INTEGER)?; // serial number
        // The algorithm is stated twice; only this copy is signed.
        if fields.expect(der::SEQUENCE)?.whole != algorithm.whole {
            return None;
        }
        let issuer = fields.expect(der::SEQUENCE)?;
        let mut validity = Reader::new(fields.expect(der::SEQUENCE)?.value);
        let not_before = der::time(&validity.any()?)?;
        let not_after = der::time(&validity.any()?)?;
        let subject = fields.expect(der::SEQUENCE)?;
        let key = PublicKey::parse(&fields.expect(der::SEQUENCE)?)?;

        let mut certificate = Self {
            der: der.to_vec(),
            signed: signed.whole.to_vec(),
            signature: signature.to_vec(),
            signature_hash: Hash::of_signature(&algorithm)?,
            issuer: issuer.value.to_vec(),
            subject: subject.value.to_vec(),
            not_before,
            not_after,
            key,
            is_ca: false,
            extended_key_usage: Vec::new(),
            subject_uri: None,
            oidc_issuer: None,
        };
        let extensions = der::single(der::SEQUENCE, fields.expect(context(3))?.value)?;
        for extension in Reader::new(extensions.value).all()? {
            certificate.read_extension(&extension)?;
        }
        Some(certificate)
    }

    /// `None` if the extension is malformed, or critical and not understood.
    fn read_extension(&mut self, extension: &Element<'_>) -> Option<()> {
        let mut parts = Reader::new(extension.value);
        let id = parts.expect(der::OID)?.value;
        let is_critical = parts.optional(der::BOOLEAN).is_some_and(|b| b.value != [0]);
        let value = parts.expect(der::OCTET_STRING)?.value;
        match id {
            BASIC_CONSTRAINTS => {
                let mut parts = Reader::new(der::single(der::SEQUENCE, value)?.value);
                self.is_ca = parts.optional(der::BOOLEAN).is_some_and(|b| b.value != [0]);
            }
            EXTENDED_KEY_USAGE => {
                let usages = Reader::new(der::single(der::SEQUENCE, value)?.value).all()?;
                self.extended_key_usage = usages.iter().map(|u| u.value.to_vec()).collect();
            }
            SUBJECT_ALT_NAME => {
                // uniformResourceIdentifier [6]
                const URI: u8 = 0x86;
                let names = Reader::new(der::single(der::SEQUENCE, value)?.value).all()?;
                self.subject_uri = match names.iter().find(|name| name.tag == URI) {
                    Some(uri) => Some(std::str::from_utf8(uri.value).ok()?.to_string()),
                    None => None,
                };
            }
            OIDC_ISSUER_V2 => {
                self.oidc_issuer = Some(text(&Reader::new(value).any()?)?);
            }
            OIDC_ISSUER_V1 => {
                let issuer = std::str::from_utf8(value).ok()?.to_string();
                self.oidc_issuer.get_or_insert(issuer);
            }
            KEY_USAGE => {}
            _ if is_critical => return None,
            _ => {}
        }
        Some(())
    }

    pub(super) const fn is_valid_at(&self, time: i64) -> bool {
        self.not_before <= time && time <= self.not_after
    }

    pub(super) fn allows(&self, purpose: Purpose) -> bool {
        self.extended_key_usage.iter().any(|u| u == purpose.oid())
    }

    /// Whether `issuer` is the CA that signed this certificate.
    pub(super) fn is_issued_by(&self, issuer: &Self) -> bool {
        issuer.is_ca
            && self.issuer == issuer.subject
            && issuer
                .key
                .verify(self.signature_hash, &self.signed, &self.signature)
    }

    pub(super) const fn is_ca(&self) -> bool {
        self.is_ca
    }

    pub(super) fn is_self_issued(&self) -> bool {
        self.issuer == self.subject
    }

    /// The issuer's common name, for messages.
    pub(super) fn issuer_name(&self) -> String {
        common_name(&self.issuer).unwrap_or_else(|| "an unnamed CA".to_string())
    }
}

fn common_name(name: &[u8]) -> Option<String> {
    Reader::new(name).all()?.iter().find_map(|set| {
        let mut attribute = Reader::new(Reader::new(set.value).expect(der::SEQUENCE)?.value);
        (attribute.expect(der::OID)?.value == COMMON_NAME)
            .then(|| text(&attribute.any()?))
            .flatten()
    })
}

/// One of the string types that are plain ASCII or UTF-8.
fn text(element: &Element<'_>) -> Option<String> {
    matches!(element.tag, 0x0C | 0x13 | 0x16)
        .then(|| String::from_utf8(element.value.to_vec()).ok())
        .flatten()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::testing::certs::{
        Key, certificate, extension, is_ca, name, oidc_issuer, oidc_issuer_v1, san_email, san_uri,
    };
    use super::*;

    #[test]
    fn reads_what_a_certificate_says() {
        let (ca, leaf) = (Key::new(true), Key::new(false));
        let extensions = [
            san_uri("https://example.com/x"),
            oidc_issuer("https://issuer"),
            oidc_issuer_v1("https://older"),
        ];
        let der = certificate("leaf", &leaf, "ca", &ca, &extensions);
        let cert = Certificate::parse(&der).unwrap();
        assert_eq!(cert.issuer, name("ca"));
        assert_eq!(cert.issuer_name(), "ca");
        assert_eq!(cert.key.point, leaf.point());
        assert_eq!(cert.subject_uri.as_deref(), Some("https://example.com/x"));
        assert_eq!(cert.oidc_issuer.as_deref(), Some("https://issuer"));
        assert!(cert.is_valid_at(1_700_000_000), "2023");
        assert!(!cert.is_valid_at(1_500_000_000), "2017");

        let der = certificate("leaf", &leaf, "ca", &ca, &[san_email("a@b.c")]);
        assert_eq!(Certificate::parse(&der).unwrap().subject_uri, None);
    }

    #[test]
    fn only_a_ca_with_the_right_name_and_key_is_the_issuer() {
        let key = Key::new(true);
        let cert = |subject, key: &Key, issuer, issuer_key: &Key, extensions: &[Vec<u8>]| {
            Certificate::parse(&certificate(subject, key, issuer, issuer_key, extensions)).unwrap()
        };
        let leaf = cert("leaf", &Key::new(false), "ca", &key, &[san_uri("u")]);
        let ca = cert("ca", &key, "ca", &key, &[is_ca()]);
        assert!(leaf.is_issued_by(&ca), "the real one");
        assert!(ca.is_issued_by(&ca) && ca.is_self_issued(), "a root");

        let other = Key::new(true);
        assert!(!leaf.is_issued_by(&cert("ca", &other, "ca", &other, &[is_ca()])));
        assert!(!leaf.is_issued_by(&cert("cb", &key, "cb", &key, &[is_ca()])));
        assert!(!leaf.is_issued_by(&cert("ca", &key, "ca", &key, &[san_uri("u")])));
    }

    #[test]
    fn unknown_critical_extensions_and_damage_are_refused() {
        let key = Key::new(true);
        let with = |extensions: &[Vec<u8>]| certificate("x", &key, "x", &key, extensions);
        let odd = |critical| extension(&[0x2A, 0x03], critical, &[5, 0]);
        assert!(
            Certificate::parse(&with(&[odd(false)])).is_some(),
            "ignored"
        );
        assert!(
            Certificate::parse(&with(&[odd(true)])).is_none(),
            "critical"
        );

        let good = with(&[is_ca()]);
        for end in 0..good.len() {
            assert!(Certificate::parse(&good[..end]).is_none(), "{end}");
        }
        let mut signed_part_changed = good.clone();
        signed_part_changed[20] ^= 1;
        if let Some(cert) = Certificate::parse(&signed_part_changed) {
            assert!(!cert.is_issued_by(&cert), "signature must fail");
        }
        assert!(Certificate::parse(&[&*good, &[0]].concat()).is_none());
    }
}
