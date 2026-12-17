//! AMD SEV-SNP evidence verification for dstack attestations.
//!
//! Verifies, offline except for AMD KDS collateral:
//! - the VCEK -> ASK -> ARK certificate chain (ARKs pinned in `snp_roots`),
//! - the AMD KDS CRL for the ASK,
//! - the ECDSA P-384 / SHA-384 report signature,
//! - the binding between the report and the VCEK (chip_id, TCB),
//! - guest policy (no debug, no migration agent, SMT/RAPL/CTH consistency), VMPL 0,
//!   and unmasked VCEK signing key,
//! - that `HOST_DATA` binds the `mr_config` document naming `compose_hash`,
//! - that the dstack `report_data` matches the hardware report's `report_data`.
//!
//! Specification: `nearai/nearai-cloud-verifier` `py/snp_verifier.py`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{
    ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_FIXED, RSA_PSS_2048_8192_SHA384, UnparsedPublicKey,
};
use sha2::{Digest, Sha256};

use super::http::Http;
use super::report;
use super::snp_roots::{GENOA_CHAIN_PEM, MILAN_CHAIN_PEM, TURIN_CHAIN_PEM};

pub const KDS_BASE: &str = "https://kdsintf.amd.com/vcek/v1";
const MAX_ATTESTATION_HEX: usize = 20 * 1024 * 1024;
const MAX_COLLATERAL_BYTES: usize = 1024 * 1024;

const REPORT_LEN: usize = 0x4A0;
const SIGNED_LEN: usize = 0x2A0;
const MR_CONFIG_V3_HOST_DATA_DOMAIN: &[u8] = b"dstack-mr-config-v3:\x00";

// OIDs (DER encoded content bytes)
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

// AMD VCEK extensions: 1.3.6.1.4.1.3704.1.{3.{1,2,3,8,9}, 4}
const OID_BOOTLOADER: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x01];
const OID_TEE: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x02];
const OID_SNP: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x03];
const OID_UCODE: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x08];
const OID_FMC: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x09];
const OID_HWID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x04];

// Linux SNP guest driver / hypervisor certificate table GUIDs (big-endian UUID bytes).
const GUID_ASK: [u8; 16] = [
    0x4a, 0xb7, 0xb3, 0x79, 0xbb, 0xac, 0x4f, 0xe4, 0xa0, 0x2f, 0x05, 0xae, 0xf3, 0x27, 0xc7, 0x82,
];
const GUID_VCEK: [u8; 16] = [
    0x63, 0xda, 0x75, 0x8d, 0xe6, 0x64, 0x45, 0x64, 0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8, 0xac, 0xcd,
];
const GUID_VLEK: [u8; 16] = [
    0xa8, 0x07, 0x4b, 0xc2, 0xa2, 0x5a, 0x48, 0x3e, 0xaa, 0xe6, 0x39, 0xc0, 0x45, 0xa0, 0xb8, 0xa1,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DstackEvidence {
    Tdx { quote: Vec<u8> },
    SevSnp(DstackSnpEvidence),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DstackSnpEvidence {
    pub report_data: [u8; 64],
    pub report: Vec<u8>,
    pub cert_chain: Vec<Vec<u8>>,
    pub mr_config: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpClaims {
    pub product: String,
    pub report_data: [u8; 64],
    pub measurement: [u8; 48],
    pub chip_id: [u8; 64],
    pub compose_hash: [u8; 32],
    pub reported_tcb: BTreeMap<String, u8>,
}

pub trait SnpVerifier: Send + Sync {
    fn verify(&self, evidence: &DstackSnpEvidence, now_unix: u64) -> Result<SnpClaims, String>;
}

pub struct KdsSnpVerifier {
    http: Arc<dyn Http>,
    cache: Mutex<HashMap<String, Vec<u8>>>,
}

impl KdsSnpVerifier {
    pub fn new(http: Arc<dyn Http>) -> Self {
        Self {
            http,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn fetch(&self, url: &str) -> Result<Vec<u8>, String> {
        if !url.starts_with("https://kdsintf.amd.com/vcek/v1/") {
            return Err("refusing to fetch collateral outside AMD KDS".into());
        }
        if let Some(cached) = self.cache.lock().unwrap().get(url).cloned() {
            return Ok(cached);
        }
        let resp = self.http.get(url, None)?;
        if resp.status != 200 {
            return Err(format!("{url}: HTTP {}", resp.status));
        }
        if resp.body.len() > MAX_COLLATERAL_BYTES {
            return Err(format!("{url}: collateral exceeds size limit"));
        }
        self.cache
            .lock()
            .unwrap()
            .insert(url.to_string(), resp.body.clone());
        Ok(resp.body)
    }
}

impl SnpVerifier for KdsSnpVerifier {
    fn verify(&self, evidence: &DstackSnpEvidence, now_unix: u64) -> Result<SnpClaims, String> {
        verify_dstack_snp_with_fetch(evidence, now_unix, &|url| self.fetch(url))
    }
}

// --------------------------------------------------------------------------- DER & X.509

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
}

fn read_tlv(data: &[u8], offset: usize) -> Result<(Tlv<'_>, usize), String> {
    if offset + 2 > data.len() {
        return Err("truncated DER".into());
    }
    let tag = data[offset];
    if tag & 0x1f == 0x1f {
        return Err("unsupported high-tag DER".into());
    }
    let len_byte = data[offset + 1];
    let (length, pos) = if len_byte & 0x80 == 0 {
        (len_byte as usize, offset + 2)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || offset + 2 + count > data.len() {
            return Err("unsupported DER length".into());
        }
        let len_bytes = &data[offset + 2..offset + 2 + count];
        if count > 1 && len_bytes[0] == 0 {
            return Err("non-canonical DER length".into());
        }
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return Err("non-canonical DER length".into());
        }
        (len, offset + 2 + count)
    };
    let end = pos
        .checked_add(length)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| "truncated DER".to_string())?;
    Ok((
        Tlv {
            tag,
            value: &data[pos..end],
            raw: &data[offset..end],
        },
        end,
    ))
}

fn parse_exact(data: &[u8]) -> Result<Tlv<'_>, String> {
    let (item, end) = read_tlv(data, 0)?;
    if end != data.len() {
        return Err("trailing bytes after DER structure".into());
    }
    Ok(item)
}

fn children(value: &[u8]) -> Result<Vec<Tlv<'_>>, String> {
    let mut items = Vec::new();
    let mut offset = 0;
    while offset < value.len() {
        let (item, next) = read_tlv(value, offset)?;
        items.push(item);
        offset = next;
    }
    Ok(items)
}

fn der_integer_bytes<'a>(item: Tlv<'a>) -> Result<&'a [u8], String> {
    if item.tag != 0x02 || item.value.is_empty() {
        return Err("expected DER INTEGER".into());
    }
    if item.value.len() > 1
        && ((item.value[0] == 0x00 && item.value[1] & 0x80 == 0)
            || (item.value[0] == 0xff && item.value[1] & 0x80 != 0))
    {
        return Err("non-canonical DER INTEGER".into());
    }
    Ok(item.value)
}

fn der_small_int(item: Tlv<'_>) -> Result<i64, String> {
    let b = der_integer_bytes(item)?;
    if b.len() > 8 {
        return Err("DER INTEGER out of range".into());
    }
    let sign_byte = if b[0] & 0x80 != 0 { 0xff } else { 0x00 };
    let mut buf = [sign_byte; 8];
    buf[8 - b.len()..].copy_from_slice(b);
    Ok(i64::from_be_bytes(buf))
}

fn der_u8(value: &[u8]) -> Result<u8, String> {
    let n = der_small_int(parse_exact(value)?)?;
    u8::try_from(n).map_err(|_| "TCB component out of range".to_string())
}

fn bit_string<'a>(item: Tlv<'a>) -> Result<&'a [u8], String> {
    if item.tag != 0x03 || item.value.is_empty() || item.value[0] != 0 {
        return Err("malformed BIT STRING".into());
    }
    Ok(&item.value[1..])
}

/// Converts a UTC civil date-time to Unix seconds (equivalent to Python's `calendar.timegm`).
fn civil_to_unix(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Result<u64, String> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return Err("invalid DER timestamp".into());
    }
    let max_day = match month {
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > max_day {
        return Err("invalid DER day for month".into());
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let ts = days * 86_400 + (hour as i64) * 3600 + (min as i64) * 60 + (sec as i64);
    u64::try_from(ts).map_err(|_| "DER timestamp before Unix epoch".to_string())
}

fn der_time(item: Tlv<'_>) -> Result<u64, String> {
    let s = std::str::from_utf8(item.value).map_err(|_| "unsupported DER time".to_string())?;
    if !s.ends_with('Z') || !s[..s.len() - 1].bytes().all(|b| b.is_ascii_digit()) {
        return Err("unsupported DER time".into());
    }
    let (year, rest) = match (item.tag, s.len()) {
        (0x17, 13) => {
            let yy: i64 = s[0..2].parse().map_err(|_| "unsupported DER time")?;
            let yyyy = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (yyyy, &s[2..12])
        }
        (0x18, 15) => {
            let yyyy: i64 = s[0..4].parse().map_err(|_| "unsupported DER time")?;
            (yyyy, &s[4..14])
        }
        _ => return Err("unsupported DER time".into()),
    };
    let month: u32 = rest[0..2].parse().map_err(|_| "unsupported DER time")?;
    let day: u32 = rest[2..4].parse().map_err(|_| "unsupported DER time")?;
    let hour: u32 = rest[4..6].parse().map_err(|_| "unsupported DER time")?;
    let min: u32 = rest[6..8].parse().map_err(|_| "unsupported DER time")?;
    let sec: u32 = rest[8..10].parse().map_err(|_| "unsupported DER time")?;
    civil_to_unix(year, month, day, hour, min, sec)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SigAlg {
    EcdsaSha384,
    RsaPssSha384,
}

fn check_signature_algorithm(alg: Tlv<'_>) -> Result<SigAlg, String> {
    if alg.tag != 0x30 {
        return Err("malformed signature algorithm".into());
    }
    let parts = children(alg.value)?;
    if parts.is_empty() || parts[0].tag != 0x06 {
        return Err("malformed signature algorithm".into());
    }
    let oid = parts[0].value;
    if oid == OID_ECDSA_SHA384 && parts.len() == 1 {
        return Ok(SigAlg::EcdsaSha384);
    }
    if oid == OID_RSA_PSS && parts.len() == 2 && parts[1].tag == 0x30 {
        let mut fields: HashMap<u8, Tlv<'_>> = HashMap::new();
        for item in children(parts[1].value)? {
            fields.insert(item.tag, item);
        }
        let hash_is_sha384 = |item: Tlv<'_>| -> Result<bool, String> {
            let inner = children(item.value)?;
            if inner.is_empty() || inner[0].tag != 0x30 {
                return Ok(false);
            }
            let seq = children(inner[0].value)?;
            Ok(!seq.is_empty() && seq[0].tag == 0x06 && seq[0].value == OID_SHA384)
        };
        let Some(&f0) = fields.get(&0xa0) else {
            return Err("unsupported signature algorithm".into());
        };
        let Some(&f1) = fields.get(&0xa1) else {
            return Err("unsupported signature algorithm".into());
        };
        let Some(&f2) = fields.get(&0xa2) else {
            return Err("unsupported signature algorithm".into());
        };
        if !hash_is_sha384(f0)? {
            return Err("unsupported signature algorithm".into());
        }
        let mgf_outer = children(f1.value)?;
        if mgf_outer.len() != 1 || mgf_outer[0].tag != 0x30 {
            return Err("unsupported signature algorithm".into());
        }
        let mgf_parts = children(mgf_outer[0].value)?;
        if mgf_parts.len() != 2 || mgf_parts[0].tag != 0x06 || mgf_parts[0].value != OID_MGF1 {
            return Err("unsupported signature algorithm".into());
        }
        if mgf_parts[1].tag != 0x30 {
            return Err("unsupported signature algorithm".into());
        }
        let mgf_hash = children(mgf_parts[1].value)?;
        if mgf_hash.is_empty() || mgf_hash[0].tag != 0x06 || mgf_hash[0].value != OID_SHA384 {
            return Err("unsupported signature algorithm".into());
        }
        let salt_parts = children(f2.value)?;
        if salt_parts.len() != 1 || der_small_int(salt_parts[0])? != 48 {
            return Err("unsupported signature algorithm".into());
        }
        if let Some(&f3) = fields.get(&0xa3) {
            let trailer_parts = children(f3.value)?;
            if trailer_parts.len() != 1 || der_small_int(trailer_parts[0])? != 1 {
                return Err("unsupported signature algorithm".into());
            }
        }
        return Ok(SigAlg::RsaPssSha384);
    }
    Err("unsupported signature algorithm".into())
}

enum SpkiKey<'a> {
    EcP384(&'a [u8]),
    Rsa(&'a [u8]),
}

fn parse_spki(spki_der: &[u8]) -> Result<SpkiKey<'_>, String> {
    let top = parse_exact(spki_der)?;
    if top.tag != 0x30 {
        return Err("unusable issuer public key".into());
    }
    let parts = children(top.value)?;
    if parts.len() != 2 || parts[0].tag != 0x30 {
        return Err("unusable issuer public key".into());
    }
    let alg_parts = children(parts[0].value)?;
    if alg_parts.is_empty() || alg_parts[0].tag != 0x06 {
        return Err("unusable issuer public key".into());
    }
    let key_bytes = bit_string(parts[1])?;
    let oid = alg_parts[0].value;
    if oid == OID_EC_PUBLIC_KEY {
        if alg_parts.len() != 2 || alg_parts[1].tag != 0x06 || alg_parts[1].value != OID_SECP384R1 {
            return Err("EC key is not P-384".into());
        }
        if key_bytes.len() != 97 || key_bytes[0] != 0x04 {
            return Err("EC P-384 key is not an uncompressed point".into());
        }
        return Ok(SpkiKey::EcP384(key_bytes));
    }
    if oid == OID_RSA_ENCRYPTION || oid == OID_RSA_PSS {
        return Ok(SpkiKey::Rsa(key_bytes));
    }
    Err("unusable issuer public key".into())
}

fn verify_signed(spki_der: &[u8], alg: Tlv<'_>, tbs: &[u8], sig: &[u8]) -> Result<(), String> {
    let kind = check_signature_algorithm(alg)?;
    let key = parse_spki(spki_der)?;
    match (kind, key) {
        (SigAlg::EcdsaSha384, SpkiKey::EcP384(point)) => {
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, point)
                .verify(tbs, sig)
                .map_err(|_| "certificate or CRL signature is invalid".to_string())
        }
        (SigAlg::RsaPssSha384, SpkiKey::Rsa(rsa_der)) => {
            UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA384, rsa_der)
                .verify(tbs, sig)
                .map_err(|_| "certificate or CRL signature is invalid".to_string())
        }
        _ => Err("signature algorithm does not match the issuer key".into()),
    }
}

type Extensions<'a> = HashMap<&'a [u8], (bool, &'a [u8])>;

struct Cert<'a> {
    tbs: &'a [u8],
    outer_alg: Tlv<'a>,
    signature: &'a [u8],
    serial: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    not_before: u64,
    not_after: u64,
    spki: &'a [u8],
    extensions: Extensions<'a>,
}

impl<'a> Cert<'a> {
    fn extension(&self, oid: &[u8]) -> Result<&'a [u8], String> {
        self.extensions
            .get(oid)
            .map(|&(_, v)| v)
            .ok_or_else(|| "certificate lacks required extension".to_string())
    }

    fn is_ca(&self) -> bool {
        let Some(&(_, raw)) = self.extensions.get(OID_BASIC_CONSTRAINTS) else {
            return false;
        };
        let Ok(seq) = parse_exact(raw) else {
            return false;
        };
        let Ok(parts) = children(seq.value) else {
            return false;
        };
        !parts.is_empty() && parts[0].tag == 0x01 && parts[0].value != [0x00]
    }
}

fn parse_extensions<'a>(items: &[Tlv<'a>]) -> Result<Extensions<'a>, String> {
    let mut result = HashMap::new();
    for ext in items {
        if ext.tag != 0x30 {
            return Err("malformed extension".into());
        }
        let parts = children(ext.value)?;
        if !(parts.len() == 2 || parts.len() == 3) || parts[0].tag != 0x06 {
            return Err("malformed extension".into());
        }
        let critical = if parts.len() == 3 {
            if parts[1].tag != 0x01 {
                return Err("malformed extension".into());
            }
            parts[1].value != [0x00]
        } else {
            false
        };
        let octets = parts[parts.len() - 1];
        if octets.tag != 0x04 {
            return Err("malformed extension".into());
        }
        if result.insert(parts[0].value, (critical, octets.value)).is_some() {
            return Err("duplicate certificate extension".into());
        }
    }
    Ok(result)
}

fn parse_cert<'a>(der: &'a [u8]) -> Result<Cert<'a>, String> {
    let cert = parse_exact(der)?;
    let top = children(cert.value)?;
    if cert.tag != 0x30 || top.len() != 3 {
        return Err("malformed certificate".into());
    }
    let tbs = top[0];
    if tbs.tag != 0x30 {
        return Err("malformed certificate".into());
    }
    let fields = children(tbs.value)?;
    let idx = if !fields.is_empty() && fields[0].tag == 0xa0 {
        1
    } else {
        0
    };
    if fields.len() < idx + 6 {
        return Err("malformed certificate".into());
    }
    let serial = der_integer_bytes(fields[idx])?;
    let inner_alg = fields[idx + 1];
    let issuer = fields[idx + 2];
    let validity = fields[idx + 3];
    let subject = fields[idx + 4];
    let spki = fields[idx + 5];
    if inner_alg.raw != top[1].raw {
        return Err("certificate signature algorithm mismatch".into());
    }
    if validity.tag != 0x30 {
        return Err("malformed validity".into());
    }
    let times = children(validity.value)?;
    if times.len() != 2 {
        return Err("malformed validity".into());
    }
    let not_before = der_time(times[0])?;
    let not_after = der_time(times[1])?;
    let mut extensions = HashMap::new();
    for &extra in &fields[idx + 6..] {
        if extra.tag == 0xa3 {
            let ext_seq = parse_exact(extra.value)?;
            if ext_seq.tag != 0x30 {
                return Err("malformed extensions".into());
            }
            extensions = parse_extensions(&children(ext_seq.value)?)?;
        }
    }
    Ok(Cert {
        tbs: tbs.raw,
        outer_alg: top[1],
        signature: bit_string(top[2])?,
        serial,
        issuer: issuer.raw,
        subject: subject.raw,
        not_before,
        not_after,
        spki: spki.raw,
        extensions,
    })
}

fn verify_cert(cert: &Cert<'_>, issuer: &Cert<'_>) -> Result<(), String> {
    verify_signed(issuer.spki, cert.outer_alg, cert.tbs, cert.signature)
}

fn pem_to_der(pem: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let text = std::str::from_utf8(pem).map_err(|_| "PEM certificate is not UTF-8".to_string())?;
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(begin) {
        let after_begin = &rest[start + begin.len()..];
        let stop = after_begin
            .find(end)
            .ok_or_else(|| "unterminated PEM certificate".to_string())?;
        let body: String = after_begin[..stop]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = STANDARD
            .decode(body)
            .map_err(|e| format!("invalid base64 in PEM certificate: {e}"))?;
        certs.push(der);
        rest = &after_begin[stop + end.len()..];
    }
    Ok(certs)
}

fn certificate_der(data: &[u8]) -> Result<Vec<u8>, String> {
    let trimmed = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &data[i..])
        .unwrap_or(data);
    if trimmed.starts_with(b"-----BEGIN CERTIFICATE-----") {
        let blocks = pem_to_der(data)?;
        if blocks.len() != 1 {
            return Err("expected one PEM certificate".into());
        }
        return Ok(blocks.into_iter().next().unwrap());
    }
    Ok(data.to_vec())
}

// --------------------------------------------------------------------------- anchors & CRL

struct Anchor {
    ark_der: Vec<u8>,
    ask_der: Vec<u8>,
}

fn validate_anchor(ask_der: &[u8], ark_der: &[u8]) -> Result<(), String> {
    let ark = parse_cert(ark_der)?;
    let ask = parse_cert(ask_der)?;
    if !ark.is_ca() || !ask.is_ca() || ark.subject != ark.issuer || ask.issuer != ark.subject {
        return Err("invalid AMD ASK/ARK pair".into());
    }
    verify_cert(&ark, &ark)?;
    verify_cert(&ask, &ark)?;
    Ok(())
}

fn pinned_anchor(product: &str) -> Result<Anchor, String> {
    let pem = match product {
        "milan" => MILAN_CHAIN_PEM,
        "genoa" => GENOA_CHAIN_PEM,
        "turin" => TURIN_CHAIN_PEM,
        _ => return Err(format!("no trust anchor for {product}")),
    };
    let blocks = pem_to_der(pem.as_bytes())?;
    if blocks.len() != 2 {
        return Err(format!("invalid pinned AMD root chain for {product}"));
    }
    let ask_der = blocks[0].clone();
    let ark_der = blocks[1].clone();
    validate_anchor(&ask_der, &ark_der)?;
    Ok(Anchor { ark_der, ask_der })
}

fn check_crl(ark: &Cert<'_>, ask: &Cert<'_>, crl_der: &[u8], now_unix: u64) -> Result<(), String> {
    let crl = parse_exact(crl_der)?;
    if crl.tag != 0x30 {
        return Err("malformed AMD CRL".into());
    }
    let top = children(crl.value)?;
    if top.len() != 3 || top[0].tag != 0x30 {
        return Err("malformed AMD CRL".into());
    }
    let tbs = children(top[0].value)?;
    let mut idx = if !tbs.is_empty() && tbs[0].tag == 0x02 {
        1
    } else {
        0
    };
    if tbs.len() < idx + 3 {
        return Err("malformed AMD CRL".into());
    }
    let inner_alg = tbs[idx];
    let issuer = tbs[idx + 1];
    let this_update = tbs[idx + 2];
    idx += 3;
    let mut next_update = None;
    if idx < tbs.len() && (tbs[idx].tag == 0x17 || tbs[idx].tag == 0x18) {
        next_update = Some(tbs[idx]);
        idx += 1;
    }
    let mut revoked: Vec<&[u8]> = Vec::new();
    let mut critical = false;
    for &extra in &tbs[idx..] {
        if extra.tag == 0x30 {
            for entry in children(extra.value)? {
                if entry.tag != 0x30 {
                    return Err("malformed AMD CRL entry".into());
                }
                let parts = children(entry.value)?;
                if parts.len() < 2 {
                    return Err("malformed AMD CRL entry".into());
                }
                revoked.push(der_integer_bytes(parts[0])?);
                if parts.len() == 3 {
                    if parts[2].tag != 0x30 {
                        return Err("malformed AMD CRL entry".into());
                    }
                    let exts = parse_extensions(&children(parts[2].value)?)?;
                    critical |= exts.values().any(|&(c, _)| c);
                } else if parts.len() > 3 {
                    return Err("malformed AMD CRL entry".into());
                }
            }
        } else if extra.tag == 0xa0 {
            let ext_seq = parse_exact(extra.value)?;
            if ext_seq.tag != 0x30 {
                return Err("malformed AMD CRL".into());
            }
            let exts = parse_extensions(&children(ext_seq.value)?)?;
            critical |= exts.values().any(|&(c, _)| c);
        } else {
            return Err("malformed AMD CRL".into());
        }
    }
    if inner_alg.raw != top[1].raw || issuer.raw != ark.subject {
        return Err("invalid AMD CRL issuer or encoding".into());
    }
    verify_signed(ark.spki, top[1], top[0].raw, bit_string(top[2])?)?;
    let next_update = next_update.ok_or_else(|| "AMD CRL is not current".to_string())?;
    let this_ts = der_time(this_update)?;
    let next_ts = der_time(next_update)?;
    if !(this_ts <= now_unix && now_unix < next_ts) {
        return Err("AMD CRL is not current".into());
    }
    if critical {
        return Err("unsupported critical AMD CRL extension".into());
    }
    if revoked.contains(&ask.serial) {
        return Err("AMD ASK is revoked".into());
    }
    Ok(())
}

// --------------------------------------------------------------------------- SNP report & verification

struct SnpReport<'a> {
    raw: &'a [u8],
    policy: u64,
    vmpl: u32,
    plat_info: u64,
    key_info: u32,
    report_data: [u8; 64],
    measurement: [u8; 48],
    host_data: [u8; 32],
    reported_tcb_raw: [u8; 8],
    cpuid: (u8, u8, u8),
    chip_id: [u8; 64],
    sig_algo: u32,
}

impl SnpReport<'_> {
    fn debug_allowed(&self) -> bool {
        (self.policy >> 19) & 1 != 0
    }
    fn migration_agent_allowed(&self) -> bool {
        (self.policy >> 18) & 1 != 0
    }
    fn signing_key(&self) -> u32 {
        (self.key_info >> 2) & 7
    }
    fn chip_key_masked(&self) -> bool {
        (self.key_info >> 1) & 1 != 0
    }
}

fn parse_report(report: &[u8]) -> Result<SnpReport<'_>, String> {
    if report.len() != REPORT_LEN {
        return Err("invalid SNP report length".into());
    }
    let version = u32::from_le_bytes(report[0..4].try_into().unwrap());
    if !(3..=5).contains(&version) {
        return Err(format!(
            "unsupported SNP report version {version}; version 3 or later is required"
        ));
    }
    let policy = u64::from_le_bytes(report[0x08..0x10].try_into().unwrap());
    let vmpl = u32::from_le_bytes(report[0x30..0x34].try_into().unwrap());
    let sig_algo = u32::from_le_bytes(report[0x34..0x38].try_into().unwrap());
    let plat_info = u64::from_le_bytes(report[0x40..0x48].try_into().unwrap());
    let key_info = u32::from_le_bytes(report[0x48..0x4c].try_into().unwrap());
    Ok(SnpReport {
        raw: report,
        policy,
        vmpl,
        plat_info,
        key_info,
        report_data: report[0x50..0x90].try_into().unwrap(),
        measurement: report[0x90..0xc0].try_into().unwrap(),
        host_data: report[0xc0..0xe0].try_into().unwrap(),
        reported_tcb_raw: report[0x180..0x188].try_into().unwrap(),
        cpuid: (report[0x188], report[0x189], report[0x18a]),
        chip_id: report[0x1a0..0x1e0].try_into().unwrap(),
        sig_algo,
    })
}

fn product_from_cpuid(cpuid: (u8, u8, u8)) -> Result<&'static str, String> {
    let (family, model, _) = cpuid;
    if family == 0x19 && model <= 0x0f {
        return Ok("milan");
    }
    if family == 0x19 && ((0x10..=0x1f).contains(&model) || (0xa0..=0xaf).contains(&model)) {
        return Ok("genoa");
    }
    if family == 0x1a && model <= 0x11 {
        return Ok("turin");
    }
    Err(format!(
        "unsupported AMD CPU (family 0x{family:x}, model 0x{model:x})"
    ))
}

fn kds_name(product: &str) -> Result<&'static str, String> {
    match product {
        "milan" => Ok("Milan"),
        "genoa" => Ok("Genoa"),
        "turin" => Ok("Turin"),
        _ => Err(format!("no trust anchor for {product}")),
    }
}

fn parse_tcb(raw: &[u8; 8], product: &str) -> BTreeMap<String, u8> {
    let mut m = BTreeMap::new();
    if product == "turin" {
        m.insert("fmc".into(), raw[0]);
        m.insert("bootloader".into(), raw[1]);
        m.insert("tee".into(), raw[2]);
        m.insert("snp".into(), raw[3]);
        m.insert("microcode".into(), raw[7]);
    } else {
        m.insert("bootloader".into(), raw[0]);
        m.insert("tee".into(), raw[1]);
        m.insert("snp".into(), raw[6]);
        m.insert("microcode".into(), raw[7]);
    }
    m
}

fn vcek_url(product: &str, report: &SnpReport<'_>) -> Result<String, String> {
    let tcb = parse_tcb(&report.reported_tcb_raw, product);
    let chip = if product == "turin" {
        &report.chip_id[..8]
    } else {
        &report.chip_id[..]
    };
    let mut url = format!(
        "{KDS_BASE}/{}/{}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
        kds_name(product)?,
        hex::encode(chip),
        tcb["bootloader"],
        tcb["tee"],
        tcb["snp"],
        tcb["microcode"]
    );
    if let Some(fmc) = tcb.get("fmc") {
        url.push_str(&format!("&fmcSPL={fmc}"));
    }
    Ok(url)
}

fn certificate_table(table: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let mut ask: Option<&[u8]> = None;
    let mut vcek: Option<&[u8]> = None;
    let limit = table.len() - (table.len() % 24);
    for offset in (0..limit).step_by(24) {
        let entry = &table[offset..offset + 24];
        if entry == [0u8; 24] {
            return match (ask, vcek) {
                (Some(a), Some(v)) => Ok((a, v)),
                _ => Err("SNP certificate table lacks the ASK or VCEK".into()),
            };
        }
        let guid = &entry[0..16];
        let start = u32::from_le_bytes(entry[16..20].try_into().unwrap()) as usize;
        let size = u32::from_le_bytes(entry[20..24].try_into().unwrap()) as usize;
        let end = start
            .checked_add(size)
            .filter(|&e| start >= 24 && size > 0 && e <= table.len())
            .ok_or_else(|| "invalid SNP certificate range".to_string())?;
        let data = &table[start..end];
        if guid == GUID_ASK {
            if ask.is_some() {
                return Err("duplicate SNP ASK".into());
            }
            ask = Some(data);
        } else if guid == GUID_VCEK {
            if vcek.is_some() {
                return Err("duplicate SNP VCEK".into());
            }
            vcek = Some(data);
        } else if guid == GUID_VLEK {
            return Err("VLEK-signed reports are not supported".into());
        }
    }
    Err("unterminated SNP certificate table".into())
}

fn host_data_for_document(document: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(MR_CONFIG_V3_HOST_DATA_DOMAIN);
    h.update(document.as_bytes());
    h.finalize().into()
}

pub fn verify_dstack_snp_with_fetch(
    evidence: &DstackSnpEvidence,
    now_unix: u64,
    fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>,
) -> Result<SnpClaims, String> {
    let report = parse_report(&evidence.report)?;
    if report.sig_algo != 1 {
        return Err("unsupported report signature algorithm".into());
    }
    let product = product_from_cpuid(report.cpuid)?;
    let pinned = pinned_anchor(product)?;
    let base = format!("{KDS_BASE}/{}", kds_name(product)?);

    let (ask_der, vcek_der) = match evidence.cert_chain.len() {
        0 => {
            let chain_pem = fetch(&format!("{base}/cert_chain"))?;
            let chain = pem_to_der(&chain_pem)?;
            let ask = chain
                .into_iter()
                .next()
                .ok_or_else(|| "KDS returned no ASK".to_string())?;
            let vcek_raw = fetch(&vcek_url(product, &report)?)?;
            (ask, certificate_der(&vcek_raw)?)
        }
        1 => {
            let (ask_raw, vcek_raw) = certificate_table(&evidence.cert_chain[0])?;
            (certificate_der(ask_raw)?, certificate_der(vcek_raw)?)
        }
        2 => (
            certificate_der(&evidence.cert_chain[0])?,
            certificate_der(&evidence.cert_chain[1])?,
        ),
        _ => return Err("invalid SNP certificate chain".into()),
    };

    // AMD may rotate the ASK; the pinned ARK must always sign it.
    let effective_ask_der = if ask_der == pinned.ask_der {
        pinned.ask_der.clone()
    } else {
        validate_anchor(&ask_der, &pinned.ark_der)?;
        ask_der
    };
    let ark = parse_cert(&pinned.ark_der)?;
    let ask = parse_cert(&effective_ask_der)?;
    let vcek = parse_cert(&vcek_der)?;
    if vcek.issuer != ask.subject {
        return Err("VCEK was not issued by the ASK".into());
    }
    verify_cert(&vcek, &ask)?;
    for cert in [&vcek, &ask, &ark] {
        if !(cert.not_before <= now_unix && now_unix <= cert.not_after) {
            return Err("certificate is outside its validity period".into());
        }
    }
    let crl_der = fetch(&format!("{base}/crl"))?;
    check_crl(&ark, &ask, &crl_der, now_unix)?;

    // Report signature: ECDSA P-384 / SHA-384 over [0, 0x2A0), r and s little-endian.
    let SpkiKey::EcP384(vcek_point) = parse_spki(vcek.spki)? else {
        return Err("VCEK key is not P-384".into());
    };
    let sig = &report.raw[SIGNED_LEN..SIGNED_LEN + 144];
    if sig[48..72].iter().any(|&b| b != 0) || sig[72 + 48..144].iter().any(|&b| b != 0) {
        return Err("malformed report signature".into());
    }
    let mut fixed_sig = [0u8; 96];
    for i in 0..48 {
        fixed_sig[i] = sig[47 - i];
        fixed_sig[48 + i] = sig[72 + 47 - i];
    }
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, vcek_point)
        .verify(&report.raw[..SIGNED_LEN], &fixed_sig)
        .map_err(|_| "report signature is invalid".to_string())?;

    // Report <-> VCEK binding: chip_id and TCB.
    let reported_tcb = parse_tcb(&report.reported_tcb_raw, product);
    let hwid = vcek.extension(OID_HWID)?;
    let valid_len = |n: usize| n == 64 || (product == "turin" && n == 8);
    let chip = if valid_len(hwid.len()) {
        hwid
    } else if hwid.len() >= 2
        && hwid[0] == 0x04
        && (hwid[1] as usize) == hwid.len() - 2
        && valid_len(hwid[1] as usize)
    {
        &hwid[2..]
    } else {
        return Err("unexpected VCEK HWID encoding".into());
    };
    if report.chip_id == [0u8; 64] || !report.chip_id.starts_with(chip) {
        return Err("VCEK was issued for a different chip".into());
    }
    let mut cert_tcb = BTreeMap::new();
    cert_tcb.insert("bootloader".to_string(), der_u8(vcek.extension(OID_BOOTLOADER)?)?);
    cert_tcb.insert("tee".to_string(), der_u8(vcek.extension(OID_TEE)?)?);
    cert_tcb.insert("snp".to_string(), der_u8(vcek.extension(OID_SNP)?)?);
    cert_tcb.insert("microcode".to_string(), der_u8(vcek.extension(OID_UCODE)?)?);
    if reported_tcb.contains_key("fmc") {
        cert_tcb.insert("fmc".to_string(), der_u8(vcek.extension(OID_FMC)?)?);
    }
    if cert_tcb != reported_tcb {
        return Err("VCEK was issued for a different TCB".into());
    }

    // Guest policy and signing key.
    if report.debug_allowed() {
        return Err("guest policy allows debugging".into());
    }
    if report.migration_agent_allowed() {
        return Err("guest policy allows a migration agent".into());
    }
    if report.vmpl != 0 || report.signing_key() != 0 || report.chip_key_masked() {
        return Err("report is not a VMPL0 report signed by an unmasked VCEK".into());
    }
    let smt_allowed = (report.policy >> 16) & 1 != 0;
    let rapl_required = (report.policy >> 23) & 1 != 0;
    let cth_required = (report.policy >> 24) & 1 != 0;
    let smt_enabled = (report.plat_info & 1) != 0;
    let rapl_disabled = (report.plat_info >> 3) & 1 != 0;
    let cth_enabled = (report.plat_info >> 4) & 1 != 0;
    if (smt_enabled && !smt_allowed)
        || (rapl_required && !rapl_disabled)
        || (cth_required && !cth_enabled)
    {
        return Err("platform does not satisfy the guest policy".into());
    }

    // HOST_DATA binds the exact mr_config document, which names the compose hash.
    if host_data_for_document(&evidence.mr_config) != report.host_data {
        return Err("HOST_DATA does not match mr_config".into());
    }
    let doc: serde_json::Value = serde_json::from_str(&evidence.mr_config)
        .map_err(|_| "mr_config is not a valid dstack document".to_string())?;
    if doc.get("version").and_then(|v| v.as_u64()) != Some(3) {
        return Err("unsupported mr_config document".into());
    }
    let compose_hex = doc
        .get("compose_hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "mr_config is not a valid dstack document".to_string())?;
    let compose_hash = report::hex32(compose_hex)
        .map_err(|_| "mr_config is not a valid dstack document".to_string())?;

    if evidence.report_data != report.report_data {
        return Err("SNP report_data does not match the dstack report_data".into());
    }

    Ok(SnpClaims {
        product: product.to_string(),
        report_data: report.report_data,
        measurement: report.measurement,
        chip_id: report.chip_id,
        compose_hash,
        reported_tcb,
    })
}

// --------------------------------------------------------------------------- dstack_attestation decoding

struct ScaleReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ScaleReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| "truncated SCALE attestation".to_string())?;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn compact(&mut self) -> Result<usize, String> {
        let first = self.take(1)?[0];
        let mode = first & 3;
        let val = match mode {
            0 => (first >> 2) as u64,
            1 => (((first as u16) | ((self.take(1)?[0] as u16) << 8)) >> 2) as u64,
            2 => {
                let tail = self.take(3)?;
                let raw = (first as u32)
                    | ((tail[0] as u32) << 8)
                    | ((tail[1] as u32) << 16)
                    | ((tail[2] as u32) << 24);
                (raw >> 2) as u64
            }
            _ => {
                let count = ((first >> 2) + 4) as usize;
                if count > 4 {
                    return Err("SCALE length too large".into());
                }
                let raw = self.take(count)?;
                let mut buf = [0u8; 4];
                buf[..count].copy_from_slice(raw);
                u32::from_le_bytes(buf) as u64
            }
        };
        usize::try_from(val).map_err(|_| "SCALE length too large".to_string())
    }

    fn bytes_vec(&mut self) -> Result<Vec<u8>, String> {
        let n = self.compact()?;
        Ok(self.take(n)?.to_vec())
    }

    fn string(&mut self) -> Result<String, String> {
        let bytes = self.bytes_vec()?;
        String::from_utf8(bytes).map_err(|_| "invalid SCALE string".to_string())
    }
}

fn decode_scale(data: &[u8]) -> Result<DstackEvidence, String> {
    let mut r = ScaleReader { data, pos: 0 };
    let _version = r.take(1)?[0];
    let kind = r.take(1)?[0];
    if kind == 0 {
        return Ok(DstackEvidence::Tdx {
            quote: r.bytes_vec()?,
        });
    }
    if kind != 3 {
        return Err(format!("unsupported dstack platform (SCALE kind {kind})"));
    }
    let report = r.bytes_vec()?;
    let cert_count = r.compact()?;
    if cert_count > 64 {
        return Err("too many certificates in SCALE attestation".into());
    }
    let mut cert_chain = Vec::with_capacity(cert_count);
    for _ in 0..cert_count {
        cert_chain.push(r.bytes_vec()?);
    }
    let mr_config = r.string()?;
    let event_count = r.compact()?;
    if event_count > 4096 {
        return Err("too many runtime events in SCALE attestation".into());
    }
    for _ in 0..event_count {
        let _ = r.string()?;
        let _ = r.bytes_vec()?;
    }
    let report_data: [u8; 64] = r.take(64)?.try_into().unwrap();
    let _config = r.string()?;
    if r.pos != data.len() {
        return Err("trailing SCALE attestation data".into());
    }
    Ok(DstackEvidence::SevSnp(DstackSnpEvidence {
        report_data,
        report,
        cert_chain,
        mr_config,
    }))
}

enum MpVal {
    Null,
    Bool,
    Int(i64),
    Uint(u64),
    Bytes(Vec<u8>),
    Str(String),
    Array(Vec<MpVal>),
    Map(Vec<(String, MpVal)>),
}

struct MsgPackReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> MsgPackReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| "truncated MessagePack attestation".to_string())?;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn uint(&mut self, n: usize) -> Result<usize, String> {
        let raw = self.take(n)?;
        let mut buf = [0u8; 8];
        buf[8 - n..].copy_from_slice(raw);
        usize::try_from(u64::from_be_bytes(buf))
            .map_err(|_| "MessagePack length too large".to_string())
    }

    fn value(&mut self, depth: usize) -> Result<MpVal, String> {
        if depth > 16 {
            return Err("MessagePack nesting too deep".into());
        }
        let b = self.take(1)?[0];
        match b {
            0x00..=0x7f => Ok(MpVal::Int(b as i64)),
            0xe0..=0xff => Ok(MpVal::Int((b as i8) as i64)),
            0x80..=0x8f => self.map((b & 0x0f) as usize, depth),
            0x90..=0x9f => self.array((b & 0x0f) as usize, depth),
            0xa0..=0xbf => self.text((b & 0x1f) as usize),
            0xc0 => Ok(MpVal::Null),
            0xc2 | 0xc3 => Ok(MpVal::Bool),
            0xc4..=0xc6 => {
                let n = self.uint(1 << (b - 0xc4))?;
                Ok(MpVal::Bytes(self.take(n)?.to_vec()))
            }
            0xcc..=0xcf => {
                let width = 1 << (b - 0xcc);
                let raw = self.take(width)?;
                let mut buf = [0u8; 8];
                buf[8 - width..].copy_from_slice(raw);
                Ok(MpVal::Uint(u64::from_be_bytes(buf)))
            }
            0xd0..=0xd3 => {
                let width = 1 << (b - 0xd0);
                let raw = self.take(width)?;
                let sign = if raw[0] & 0x80 != 0 { 0xff } else { 0x00 };
                let mut buf = [sign; 8];
                buf[8 - width..].copy_from_slice(raw);
                Ok(MpVal::Int(i64::from_be_bytes(buf)))
            }
            0xd9..=0xdb => {
                let n = self.uint(1 << (b - 0xd9))?;
                self.text(n)
            }
            0xdc => {
                let n = self.uint(2)?;
                self.array(n, depth)
            }
            0xdd => {
                let n = self.uint(4)?;
                self.array(n, depth)
            }
            0xde => {
                let n = self.uint(2)?;
                self.map(n, depth)
            }
            0xdf => {
                let n = self.uint(4)?;
                self.map(n, depth)
            }
            _ => Err("unsupported MessagePack type".into()),
        }
    }

    fn text(&mut self, n: usize) -> Result<MpVal, String> {
        let bytes = self.take(n)?.to_vec();
        let s = String::from_utf8(bytes).map_err(|_| "invalid MessagePack string".to_string())?;
        Ok(MpVal::Str(s))
    }

    fn array(&mut self, n: usize, depth: usize) -> Result<MpVal, String> {
        let mut out = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            out.push(self.value(depth + 1)?);
        }
        Ok(MpVal::Array(out))
    }

    fn map(&mut self, n: usize, depth: usize) -> Result<MpVal, String> {
        let mut out = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            let MpVal::Str(key) = self.value(depth + 1)? else {
                return Err("invalid MessagePack map".into());
            };
            if out.iter().any(|(k, _): &(String, MpVal)| k == &key) {
                return Err("invalid MessagePack map".into());
            }
            let val = self.value(depth + 1)?;
            out.push((key, val));
        }
        Ok(MpVal::Map(out))
    }
}

fn mp_get<'a>(map: &'a [(String, MpVal)], key: &str) -> Option<&'a MpVal> {
    map.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn mp_as_bytes(v: &MpVal) -> Result<Vec<u8>, String> {
    match v {
        MpVal::Bytes(b) => Ok(b.clone()),
        MpVal::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let byte = match item {
                    MpVal::Int(n) => u8::try_from(*n).ok(),
                    MpVal::Uint(n) => u8::try_from(*n).ok(),
                    _ => None,
                }
                .ok_or_else(|| "malformed MessagePack byte field".to_string())?;
                out.push(byte);
            }
            Ok(out)
        }
        _ => Err("malformed MessagePack byte field".into()),
    }
}

fn decode_msgpack(data: &[u8]) -> Result<DstackEvidence, String> {
    let mut r = MsgPackReader { data, pos: 0 };
    let MpVal::Map(envelope) = r.value(0)? else {
        return Err("unsupported dstack attestation version".into());
    };
    if r.pos != data.len() {
        return Err("trailing MessagePack attestation data".into());
    }
    let version_ok = matches!(
        mp_get(&envelope, "version"),
        Some(MpVal::Int(1) | MpVal::Uint(1))
    );
    if !version_ok {
        return Err("unsupported dstack attestation version".into());
    }
    let Some(MpVal::Map(stack)) = mp_get(&envelope, "stack") else {
        return Err("unsupported dstack stack".into());
    };
    if !matches!(mp_get(stack, "kind"), Some(MpVal::Str(k)) if k == "dstack") {
        return Err("unsupported dstack stack".into());
    }
    let Some(MpVal::Map(platform)) = mp_get(&envelope, "platform") else {
        return Err("malformed dstack platform".into());
    };
    let Some(MpVal::Map(body)) = mp_get(platform, "data") else {
        return Err("malformed dstack platform".into());
    };
    let Some(MpVal::Str(kind)) = mp_get(platform, "kind") else {
        return Err("malformed dstack platform".into());
    };
    if kind == "tdx" {
        let quote = mp_get(body, "quote")
            .ok_or_else(|| "malformed MessagePack byte field".to_string())?;
        return Ok(DstackEvidence::Tdx {
            quote: mp_as_bytes(quote)?,
        });
    }
    if kind != "sev-snp" {
        return Err(format!("unsupported dstack platform {kind:?}"));
    }
    let Some(MpVal::Map(stack_data)) = mp_get(stack, "data") else {
        return Err("malformed dstack attestation".into());
    };
    let Some(MpVal::Str(mr_config)) = mp_get(body, "mr_config") else {
        return Err("malformed dstack attestation".into());
    };
    let rd_val = mp_get(stack_data, "report_data")
        .ok_or_else(|| "malformed MessagePack byte field".to_string())?;
    let rd_bytes = mp_as_bytes(rd_val)?;
    let report_data: [u8; 64] = rd_bytes
        .try_into()
        .map_err(|_| "malformed MessagePack byte field".to_string())?;
    let report = mp_get(body, "report")
        .ok_or_else(|| "malformed MessagePack byte field".to_string())
        .and_then(mp_as_bytes)?;
    let cert_chain = match mp_get(body, "cert_chain") {
        None => Vec::new(),
        Some(MpVal::Array(items)) => items
            .iter()
            .map(mp_as_bytes)
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err("malformed MessagePack byte field".into()),
    };
    Ok(DstackEvidence::SevSnp(DstackSnpEvidence {
        report_data,
        report,
        cert_chain,
        mr_config: mr_config.clone(),
    }))
}

/// Decodes the hex `dstack_attestation` field (SCALE V0 or MessagePack V1).
pub fn decode_dstack_attestation(encoded: &str) -> Result<DstackEvidence, String> {
    if encoded.is_empty() {
        return Err("dstack_attestation must be a non-empty hex string".into());
    }
    if encoded.len() > MAX_ATTESTATION_HEX {
        return Err("dstack_attestation exceeds size limit".into());
    }
    let data = hex::decode(encoded).map_err(|_| "dstack_attestation is not valid hex".to_string())?;
    match data.first().copied() {
        Some(0x00) => decode_scale(&data),
        Some(b) if (0x80..=0x8f).contains(&b) || b == 0xde || b == 0xdf => decode_msgpack(&data),
        _ => Err("unknown dstack attestation format".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scale_compact(n: usize) -> Vec<u8> {
        if n < 64 {
            vec![(n as u8) << 2]
        } else if n < 16_384 {
            let v = ((n as u16) << 2) | 1;
            v.to_le_bytes().to_vec()
        } else {
            let v = ((n as u32) << 2) | 2;
            v.to_le_bytes().to_vec()
        }
    }

    fn scale_vec(b: &[u8]) -> Vec<u8> {
        let mut out = scale_compact(b.len());
        out.extend_from_slice(b);
        out
    }

    fn make_scale_snp(report: &[u8], mr_config: &str, report_data: &[u8; 64]) -> String {
        let mut buf = vec![0x00, 0x03];
        buf.extend(scale_vec(report));
        buf.extend(scale_compact(0));
        buf.extend(scale_vec(mr_config.as_bytes()));
        buf.extend(scale_compact(1));
        buf.extend(scale_vec(b"compose-hash"));
        buf.extend(scale_vec(&[0xaa; 32]));
        buf.extend_from_slice(report_data);
        buf.extend(scale_vec(b"{}"));
        hex::encode(buf)
    }

    #[test]
    fn pinned_amd_roots_self_verify_for_all_products() {
        for product in ["milan", "genoa", "turin"] {
            let anchor = pinned_anchor(product).unwrap();
            let ark = parse_cert(&anchor.ark_der).unwrap();
            let ask = parse_cert(&anchor.ask_der).unwrap();
            assert!(ark.is_ca());
            assert!(ask.is_ca());
            assert!(ark.not_before < ark.not_after);
            assert!(ask.not_before < ask.not_after);
        }
    }

    #[test]
    fn decode_dstack_attestation_handles_scale_tdx_and_snp_and_rejects_trailing_bytes() {
        let mut tdx = vec![0x00, 0x00];
        tdx.extend(scale_vec(&[1, 2, 3, 4]));
        assert_eq!(
            decode_dstack_attestation(&hex::encode(tdx)).unwrap(),
            DstackEvidence::Tdx {
                quote: vec![1, 2, 3, 4]
            }
        );

        let rd = [0x42; 64];
        let rep = vec![0x11; REPORT_LEN];
        let encoded = make_scale_snp(&rep, r#"{"version":3}"#, &rd);
        assert_eq!(
            decode_dstack_attestation(&encoded).unwrap(),
            DstackEvidence::SevSnp(DstackSnpEvidence {
                report_data: rd,
                report: rep,
                cert_chain: vec![],
                mr_config: r#"{"version":3}"#.into(),
            })
        );

        let mut bad = hex::decode(&encoded).unwrap();
        bad.push(0x00);
        let err = decode_dstack_attestation(&hex::encode(bad)).unwrap_err();
        assert!(err.contains("trailing"), "{err}");

        assert!(decode_dstack_attestation("").is_err());
        assert!(decode_dstack_attestation("zz").is_err());
        assert!(decode_dstack_attestation("7f00").is_err());
    }

    #[test]
    fn decode_dstack_attestation_handles_msgpack_v1() {
        // Minimal MessagePack v1 map:
        // {"version": 1, "stack": {"kind": "dstack", "data": {"report_data": <bin64>}},
        //  "platform": {"kind": "sev-snp", "data": {"report": <bin4>, "mr_config": "{}"}}}
        let mut mp = Vec::new();
        let push_str = |buf: &mut Vec<u8>, s: &str| {
            buf.push(0xa0 | (s.len() as u8));
            buf.extend_from_slice(s.as_bytes());
        };
        mp.push(0x83); // map(3)
        push_str(&mut mp, "version");
        mp.push(0x01);
        push_str(&mut mp, "stack");
        mp.push(0x82); // map(2)
        push_str(&mut mp, "kind");
        push_str(&mut mp, "dstack");
        push_str(&mut mp, "data");
        mp.push(0x81); // map(1)
        push_str(&mut mp, "report_data");
        mp.push(0xc4); // bin8
        mp.push(64);
        mp.extend_from_slice(&[0x77; 64]);
        push_str(&mut mp, "platform");
        mp.push(0x82); // map(2)
        push_str(&mut mp, "kind");
        push_str(&mut mp, "sev-snp");
        push_str(&mut mp, "data");
        mp.push(0x82); // map(2)
        push_str(&mut mp, "report");
        mp.push(0xc4);
        mp.push(4);
        mp.extend_from_slice(&[1, 2, 3, 4]);
        push_str(&mut mp, "mr_config");
        push_str(&mut mp, "{}");

        let ev = decode_dstack_attestation(&hex::encode(&mp)).unwrap();
        assert_eq!(
            ev,
            DstackEvidence::SevSnp(DstackSnpEvidence {
                report_data: [0x77; 64],
                report: vec![1, 2, 3, 4],
                cert_chain: vec![],
                mr_config: "{}".into(),
            })
        );

        mp.push(0x00);
        assert!(decode_dstack_attestation(&hex::encode(mp))
            .unwrap_err()
            .contains("trailing"));
    }

    #[test]
    fn report_policy_and_cpuid_and_host_data_checks() {
        assert_eq!(product_from_cpuid((0x19, 0x01, 0)).unwrap(), "milan");
        assert_eq!(product_from_cpuid((0x19, 0x11, 0)).unwrap(), "genoa");
        assert_eq!(product_from_cpuid((0x19, 0xa0, 0)).unwrap(), "genoa");
        assert_eq!(product_from_cpuid((0x1a, 0x02, 1)).unwrap(), "turin");
        assert!(product_from_cpuid((0x18, 0x00, 0)).is_err());

        let mut raw = vec![0u8; REPORT_LEN];
        raw[0..4].copy_from_slice(&5u32.to_le_bytes());
        raw[0x34..0x38].copy_from_slice(&1u32.to_le_bytes());
        let rep = parse_report(&raw).unwrap();
        assert!(!rep.debug_allowed());
        assert!(!rep.migration_agent_allowed());
        assert_eq!(rep.vmpl, 0);
        assert_eq!(rep.signing_key(), 0);
        assert!(!rep.chip_key_masked());

        raw[0x08..0x10].copy_from_slice(&(1u64 << 19).to_le_bytes());
        assert!(parse_report(&raw).unwrap().debug_allowed());

        // HOST_DATA domain separator check.
        let hd = host_data_for_document(r#"{"version":3}"#);
        let plain: [u8; 32] = Sha256::digest(br#"{"version":3}"#).into();
        assert_ne!(hd, plain);

        // Non-v3 report is refused.
        raw[0..4].copy_from_slice(&2u32.to_le_bytes());
        assert!(parse_report(&raw).is_err());
        // Short report is refused.
        assert!(parse_report(&raw[..100]).is_err());
    }

    #[test]
    fn certificate_table_parses_and_refuses_vlek() {
        let mut table = vec![0u8; 24 * 3 + 8];
        table[0..16].copy_from_slice(&GUID_ASK);
        table[16..20].copy_from_slice(&(72u32).to_le_bytes());
        table[20..24].copy_from_slice(&(4u32).to_le_bytes());
        table[24..40].copy_from_slice(&GUID_VCEK);
        table[40..44].copy_from_slice(&(76u32).to_le_bytes());
        table[44..48].copy_from_slice(&(4u32).to_le_bytes());
        // 48..72 is all zeros (terminator)
        table[72..76].copy_from_slice(b"ASK!");
        table[76..80].copy_from_slice(b"VCEK");
        let (ask, vcek) = certificate_table(&table).unwrap();
        assert_eq!(ask, b"ASK!");
        assert_eq!(vcek, b"VCEK");

        table[0..16].copy_from_slice(&GUID_VLEK);
        assert!(certificate_table(&table)
            .unwrap_err()
            .contains("VLEK"));
    }

    #[test]
    fn civil_time_matches_known_timestamps() {
        // 2026-12-17T00:00:00Z
        let t = der_time(Tlv {
            tag: 0x17,
            value: b"261217000000Z",
            raw: &[],
        })
        .unwrap();
        assert_eq!(t, 1_797_465_600);
        let t4 = der_time(Tlv {
            tag: 0x18,
            value: b"20261217000000Z",
            raw: &[],
        })
        .unwrap();
        assert_eq!(t, t4);
        assert!(der_time(Tlv {
            tag: 0x17,
            value: b"260230000000Z",
            raw: &[],
        })
        .is_err());
    }
}
