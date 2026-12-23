//! Sigstore bundles: a signed statement, the certificate that signed it, and
//! evidence of when.

use super::signing_time::{LogEntry, NoTime, signing_time};
use super::trust::Authority;
use super::x509::{Certificate, Curve, Hash};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use yaml_rust2::Yaml;

const GITHUB_ACTIONS_ISSUER: &str = "https://token.actions.githubusercontent.com";

#[derive(Debug, Clone)]
pub(super) struct Bundle {
    payload_type: String,
    pub(super) payload: Vec<u8>,
    pub(super) signature: Vec<u8>,
    pub(super) leaf: Certificate,
    pub(super) log_entries: Vec<LogEntry>,
    /// DER `TimeStampResp`s.
    pub(super) timestamps: Vec<Vec<u8>>,
}

/// Why a bundle is not to be believed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Problem {
    /// The payload is not what the certificate's key signed.
    BadSignature,
    /// The certificate claims an issuer that did not issue it, or not for this.
    BadCertificate,
    NoTime(NoTime),
}

/// The decoded payload of a bundle's envelope. Nothing about it is checked.
pub(super) fn payload(bundle: &Yaml) -> Option<Vec<u8>> {
    decode(&bundle["dsseEnvelope"]["payload"])
}

impl Bundle {
    /// Read a bundle. The error says what is missing or unreadable.
    pub(super) fn parse(bundle: &Yaml) -> Result<Self, &'static str> {
        let envelope = &bundle["dsseEnvelope"];
        let material = &bundle["verificationMaterial"];
        // One certificate on its own, or first in a chain in older bundles.
        let leaf = [
            &material["x509CertificateChain"]["certificates"][0]["rawBytes"],
            &material["certificate"]["rawBytes"],
        ]
        .into_iter()
        .find(|raw| !raw.is_badvalue())
        .ok_or("it has no certificate")?;
        let timestamps = &material["timestampVerificationData"]["rfc3161Timestamps"];

        Ok(Self {
            payload_type: envelope["payloadType"]
                .as_str()
                .ok_or("it has no payload type")?
                .to_string(),
            payload: payload(bundle).ok_or("it has no readable payload")?,
            signature: decode(&envelope["signatures"][0]["sig"])
                .ok_or("it has no readable signature")?,
            leaf: decode(leaf)
                .and_then(|der| Certificate::parse(&der))
                .ok_or("its certificate cannot be read")?,
            // Entries in some other form prove nothing, but do no harm either.
            log_entries: list(&material["tlogEntries"])
                .iter()
                .filter_map(log_entry)
                .collect(),
            timestamps: list(timestamps)
                .iter()
                .filter_map(|stamp| decode(&stamp["signedTimestamp"]))
                .collect(),
        })
    }

    /// Check everything that does not depend on what the statement says: the
    /// signature, who issued the certificate, and that it was valid when it
    /// signed.
    pub(super) fn verify(&self, authority: &Authority) -> Result<(), Problem> {
        let hash = match self.leaf.key.curve {
            Curve::P256 => Hash::Sha256,
            Curve::P384 => Hash::Sha384,
        };
        // DSSE signs this encoding of the type and the payload.
        let mut signed = format!(
            "DSSEv1 {} {} {} ",
            self.payload_type.len(),
            self.payload_type,
            self.payload.len()
        )
        .into_bytes();
        signed.extend_from_slice(&self.payload);
        if !self.leaf.key.verify(hash, &signed, &self.signature) {
            return Err(Problem::BadSignature);
        }
        // Without a time, the certificate can still be found to be a forgery,
        // which is worth more than "no time".
        let time = signing_time(self, authority);
        let at = time.as_ref().copied().unwrap_or(self.leaf.not_before);
        if !authority.issued(&self.leaf, at) {
            return Err(Problem::BadCertificate);
        }
        time.map(|_| ()).map_err(Problem::NoTime)
    }

    /// True when the certificate was issued to a GitHub Actions job. Enterprises
    /// can have their own issuer below GitHub's, as in `<issuer>/<enterprise>`.
    pub(super) fn is_from_github_actions(&self) -> bool {
        self.leaf
            .oidc_issuer
            .as_deref()
            .and_then(|issuer| issuer.strip_prefix(GITHUB_ACTIONS_ISSUER))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }
}

fn list(value: &Yaml) -> &[Yaml] {
    value.as_vec().map_or(&[], Vec::as_slice)
}

fn log_entry(entry: &Yaml) -> Option<LogEntry> {
    // Protobuf's JSON writes 64-bit integers as strings.
    let number = |value: &Yaml| {
        value
            .as_str()
            .map_or_else(|| value.as_i64(), |text| text.parse().ok())
    };
    Some(LogEntry {
        log_id: decode(&entry["logId"]["keyId"])?,
        index: number(&entry["logIndex"])?.try_into().ok()?,
        time: number(&entry["integratedTime"])?,
        body: entry["canonicalizedBody"].as_str()?.to_string(),
        promise: decode(&entry["inclusionPromise"]["signedEntryTimestamp"])?,
    })
}

/// Base64, in the standard alphabet or the URL-safe one that some tools use.
fn decode(value: &Yaml) -> Option<Vec<u8>> {
    let text = value.as_str()?.trim();
    STANDARD
        .decode(text)
        .or_else(|_| URL_SAFE_NO_PAD.decode(text))
        .ok()
}
