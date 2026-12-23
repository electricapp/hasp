//! When an attestation was signed.
//!
//! Fulcio's certificates for workflows live for ten minutes, so by the time
//! anyone checks one it has long expired. What makes the signature good is proof
//! that it was made during those ten minutes. Without that, whoever got hold of
//! an old key could still sign with it.
//!
//! The proof is a statement by a third party: an entry in Sigstore's
//! transparency log, or a timestamp (RFC 3161). hasp checks the log's signed
//! promise to include the entry. It does not check that it kept the promise.

use super::der::{self, Reader, context};
use super::sigstore::Bundle;
use super::trust::{Authority, certificate_from_pem};
use super::x509::Hash;
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::digest;
use std::fmt::Write as _;
use yaml_rust2::Yaml;

/// One entry of a bundle's `tlogEntries`, with what the log signed.
#[derive(Debug, Clone)]
pub(super) struct LogEntry {
    pub(super) log_id: Vec<u8>,
    pub(super) index: u64,
    pub(super) time: i64,
    /// The log's record of the attestation, base64 as in the bundle.
    pub(super) body: String,
    pub(super) promise: Vec<u8>,
}

/// Why there is no time to go by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NoTime {
    /// Nothing in the bundle proves a time to hasp.
    Unproven,
    /// The signature is known to be older or younger than its certificate.
    Outside,
}

/// The time at which `bundle` was signed, as confirmed by `authority`. It lies
/// within the validity of the certificate that signed it.
pub(super) fn signing_time(bundle: &Bundle, authority: &Authority) -> Result<i64, NoTime> {
    let logged = bundle
        .log_entries
        .iter()
        .filter_map(|entry| logged_time(entry, bundle, authority));
    let stamped = bundle
        .timestamps
        .iter()
        .filter_map(|response| stamped_time(response, &bundle.signature, authority));
    let mut result = Err(NoTime::Unproven);
    for time in logged.chain(stamped) {
        if bundle.leaf.is_valid_at(time) {
            return Ok(time);
        }
        result = Err(NoTime::Outside);
    }
    result
}

// ─── Transparency log ───────────────────────────────────────────────────────

/// The time in `entry`, if a log of `authority` signed it and it is about this
/// very bundle.
fn logged_time(entry: &LogEntry, bundle: &Bundle, authority: &Authority) -> Option<i64> {
    let log = authority
        .logs
        .iter()
        .find(|log| log.id[..] == entry.log_id)?;
    // The log signs this text: canonical JSON with these four fields.
    let signed = format!(
        r#"{{"body":"{}","integratedTime":{},"logID":"{}","logIndex":{}}}"#,
        entry.body,
        entry.time,
        hex(&entry.log_id),
        entry.index
    );
    let genuine = log
        .key
        .verify(Hash::Sha256, signed.as_bytes(), &entry.promise);
    (genuine && describes(&entry.body, bundle)).then_some(entry.time)
}

/// Whether the log's record names the bundle's payload, signature and
/// certificate. Otherwise it would be the time of some other attestation.
fn describes(body: &str, bundle: &Bundle) -> bool {
    let read = || -> Option<bool> {
        let body = STANDARD.decode(body).ok()?;
        let record = super::json::parse_json_doc(std::str::from_utf8(&body).ok()?).ok()?;
        if record["kind"].as_str()? != "dsse" || record["apiVersion"].as_str()? != "0.0.1" {
            return None;
        }
        let spec = &record["spec"];
        let payload_hash = &spec["payloadHash"];
        let same_payload = payload_hash["algorithm"].as_str()? == "sha256"
            && payload_hash["value"].as_str()?
                == hex(digest::digest(&digest::SHA256, &bundle.payload).as_ref());
        let same_signer = spec["signatures"].as_vec()?.iter().any(|entry| {
            let decode = |field: &Yaml| STANDARD.decode(field.as_str()?).ok();
            decode(&entry["signature"]).is_some_and(|s| s == bundle.signature)
                && decode(&entry["verifier"])
                    .and_then(|pem| certificate_from_pem(std::str::from_utf8(&pem).ok()?))
                    .is_some_and(|der| der == bundle.leaf.der)
        });
        Some(same_payload && same_signer)
    };
    read().unwrap_or(false)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

// ─── RFC 3161 timestamps ────────────────────────────────────────────────────

const SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const TST_INFO: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04,
];
const CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
const MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

/// Whether `expected` is the digest of `data` under the algorithm with this
/// `AlgorithmIdentifier`.
fn digest_matches(algorithm: &der::Element<'_>, data: &[u8], expected: &[u8]) -> Option<bool> {
    let algorithm = match Reader::new(algorithm.value).expect(der::OID)?.value {
        SHA256 => &digest::SHA256,
        SHA384 => &digest::SHA384,
        SHA512 => &digest::SHA512,
        _ => return None,
    };
    Some(digest::digest(algorithm, data).as_ref() == expected)
}

/// The time in a `TimeStampResp`, if it is for `signature` and comes from the
/// timestamp service of `authority`.
fn stamped_time(response: &[u8], signature: &[u8], authority: &Authority) -> Option<i64> {
    let mut parts = Reader::new(der::single(der::SEQUENCE, response)?.value);
    let status = Reader::new(parts.expect(der::SEQUENCE)?.value).expect(der::INTEGER)?;
    // granted, or grantedWithMods
    if !matches!(status.value, [0 | 1]) {
        return None;
    }

    // ContentInfo around SignedData
    let mut content = Reader::new(parts.expect(der::SEQUENCE)?.value);
    if content.expect(der::OID)?.value != SIGNED_DATA {
        return None;
    }
    let signed_data = der::single(der::SEQUENCE, content.expect(context(0))?.value)?;
    let mut fields = Reader::new(signed_data.value);
    fields.expect(der::INTEGER)?; // version
    fields.expect(der::SET)?; // digest algorithms
    let mut encapsulated = Reader::new(fields.expect(der::SEQUENCE)?.value);
    if encapsulated.expect(der::OID)?.value != TST_INFO {
        return None;
    }
    let info = der::single(der::OCTET_STRING, encapsulated.expect(context(0))?.value)?.value;
    // Certificates it brings along don't matter: only bundled ones count.
    fields.optional(context(0));
    fields.optional(context(1)); // revocation lists
    let signer_infos = Reader::new(fields.expect(der::SET)?.value).all()?;

    let time = read_info(info, signature)?;
    signer_infos
        .iter()
        .any(|signer_info| is_signed(signer_info, info, time, authority).unwrap_or(false))
        .then_some(time)
}

/// The time in a `TSTInfo`, if it is about `signature`.
fn read_info(info: &[u8], signature: &[u8]) -> Option<i64> {
    let mut fields = Reader::new(der::single(der::SEQUENCE, info)?.value);
    fields.expect(der::INTEGER)?; // version
    fields.expect(der::OID)?; // policy
    let mut imprint = Reader::new(fields.expect(der::SEQUENCE)?.value);
    let algorithm = imprint.expect(der::SEQUENCE)?;
    let hash = imprint.expect(der::OCTET_STRING)?.value;
    if !digest_matches(&algorithm, signature, hash)? {
        return None;
    }
    fields.expect(der::INTEGER)?; // serial number
    der::time(&fields.any()?)
}

/// Whether this `SignerInfo` is a good signature over `info` by the timestamp
/// service of `authority`.
fn is_signed(
    signer_info: &der::Element<'_>,
    info: &[u8],
    time: i64,
    authority: &Authority,
) -> Option<bool> {
    let mut fields = Reader::new(signer_info.value);
    fields.expect(der::INTEGER)?; // version
    fields.any()?; // which certificate; the signature tells
    let digest_algorithm = fields.expect(der::SEQUENCE)?;
    let attributes = fields.expect(context(0))?;
    let signature_hash = Hash::of_signature(&fields.expect(der::SEQUENCE)?)?;
    let signature = fields.expect(der::OCTET_STRING)?.value;

    // The signature covers the attributes, and they cover the content.
    let attribute = |id: &[u8]| {
        Reader::new(attributes.value).all()?.iter().find_map(|a| {
            let mut parts = Reader::new(a.value);
            (parts.expect(der::OID)?.value == id)
                .then(|| Reader::new(parts.expect(der::SET)?.value).any())
                .flatten()
        })
    };
    if attribute(CONTENT_TYPE)?.value != TST_INFO
        || !digest_matches(&digest_algorithm, info, attribute(MESSAGE_DIGEST)?.value)?
    {
        return None;
    }
    // They are signed as the SET they are, not under the tag they have here.
    let mut signed = attributes.whole.to_vec();
    signed[0] = der::SET;
    Some(authority.timestamped(time, |key| key.verify(signature_hash, &signed, signature)))
}
