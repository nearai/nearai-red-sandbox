//! Attestation of the NEAR AI inference path: NEAR AI's attestation report
//! for every allowed model, its TDX quotes checked against Intel PCS
//! collateral, and its GPU evidence checked through NVIDIA NRAS. Every check
//! fails closed.

pub mod feed;
pub mod http;
pub mod normalize;
pub mod nras;
pub mod prompt;
pub mod record;
pub mod report;
pub mod snp;
mod snp_roots;

/// An explicit Cloud refusal, safe for the sponsored launch login path.
const CREDENTIAL_REFUSED: &str = "attestation report refused the API credential";
pub mod tdx;
pub mod trusted;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ironwire_proxy::embed::HostSecret;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use http::{BlockingHttp, Clock, Http, SystemClock};
use nras::{GpuVerifier, NrasGpuVerifier};
use report::{Evidence, ReportResponse};
use tdx::{PcsQuoteVerifier, QuoteVerifier, tcb_policy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ComposePolicy {
    /// The compose hash must be pinned in the environment's policy:
    /// `opencode/attestation-policy.json` (production) or
    /// `opencode/attestation-policy-staging.json` (staging).
    Pinned,
    /// Any compose that `mr_config_id` vouches for.
    MrConfigOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AttestOptions {
    pub allow_tcb_out_of_date: bool,
    pub compose_policy: ComposePolicy,
    pub allow_unattested_provider: bool,
}

impl Default for AttestOptions {
    fn default() -> Self {
        Self {
            allow_tcb_out_of_date: false,
            compose_policy: ComposePolicy::Pinned,
            allow_unattested_provider: false,
        }
    }
}

/// Which attested entry a compose belongs to: NEAR AI's gateway or a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Gateway,
    Model,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Gateway => "gateway",
            Role::Model => "model",
        }
    }
}

/// How an endorsed hash is compared: over the exact `app_compose` bytes, or
/// over its `instance-label-v1` normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Match {
    Exact,
    InstanceLabelV1,
}

impl Match {
    /// The feed's name for it, recorded as `compose_match`.
    pub fn as_str(self) -> &'static str {
        match self {
            Match::Exact => "exact",
            Match::InstanceLabelV1 => "instance-label-v1",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// Compiled-in pins, each with its role.
    pub pinned: BTreeMap<[u8; 32], Role>,
    /// Hashes the signed policy feed endorses.
    pub endorsed: BTreeMap<(Match, [u8; 32]), Role>,
    /// Exact compose hashes the feed revokes, pins included.
    pub revoked: BTreeSet<[u8; 32]>,
    /// The feed document's `version`, when one was merged.
    pub feed_version: Option<u64>,
    /// Exact compose hashes the user of this machine trusts, each with its
    /// role. Checked after pins and endorsements, never over a revocation.
    pub user_trusted: BTreeMap<[u8; 32], Role>,
}

/// Production's pinned composes. Compiled in: changing the pinned list needs
/// a rebuild.
pub const POLICY_JSON: &str = include_str!("../opencode/attestation-policy.json");

/// Staging's pinned composes, kept apart from production's so a build
/// trusted in one environment is never trusted in the other.
pub const POLICY_STAGING_JSON: &str = include_str!("../opencode/attestation-policy-staging.json");

/// The compiled-in policy for `near`.
pub fn policy_json(near: crate::inference::NearEnvironment) -> &'static str {
    match near {
        crate::inference::NearEnvironment::Production => POLICY_JSON,
        crate::inference::NearEnvironment::Staging => POLICY_STAGING_JSON,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PolicyFile {
    compose_hashes: Vec<PolicyEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // `recorded` and `source` document the entry.
struct PolicyEntry {
    sha256: String,
    role: Role,
    recorded: String,
    source: String,
}

/// Parses a compiled-in policy file into its pins. The feed fields start
/// empty.
pub fn load_policy(json: &str) -> Result<Policy, String> {
    let file: PolicyFile =
        serde_json::from_str(json).map_err(|e| format!("attestation-policy.json: {e}"))?;
    let mut policy = Policy::default();
    for entry in file.compose_hashes {
        let hash = report::hex32(&entry.sha256)
            .map_err(|e| format!("attestation-policy.json: sha256 {:?}: {e}", entry.sha256))?;
        if let Some(other) = policy.pinned.insert(hash, entry.role)
            && other != entry.role
        {
            return Err(format!(
                "attestation-policy.json: sha256 {} is pinned as both {} and {}",
                entry.sha256,
                other.as_str(),
                entry.role.as_str()
            ));
        }
    }
    Ok(policy)
}

/// The verified state of a session: gateway TLS fingerprints, per model the
/// attested ed25519 signing keys, and the attested gateways' ed25519 keys.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Attested {
    pub fingerprints: BTreeSet<[u8; 32]>,
    pub keys: BTreeMap<String, BTreeSet<[u8; 32]>>,
    /// The ed25519 `signing_address` of every gateway entry that passed
    /// every check (TDX quote, TCB policy, report_data binding, compose).
    /// NEAR AI production signs receipts with it, for any model.
    pub gateway_keys: BTreeSet<[u8; 32]>,
    /// Per model: nonce, raw report, per-entry TCB status, compose hash, GPU kid.
    pub evidence: Vec<Value>,
}

impl Attested {
    pub fn merge(&mut self, other: Attested) {
        self.fingerprints.extend(other.fingerprints);
        self.gateway_keys.extend(other.gateway_keys);
        for (model, keys) in other.keys {
            self.keys.entry(model).or_default().extend(keys);
        }
        self.evidence.extend(other.evidence);
    }

    /// Entries accepted by key continuity rather than a pin: an unreviewed
    /// build trusted because NEAR AI released the session's key to it. The
    /// operator is told; `compose_acceptance` records it in attestation.json.
    pub fn key_continuity(&self) -> Vec<String> {
        let mut out = vec![];
        for ev in &self.evidence {
            let model = ev["model"].as_str().unwrap_or("?");
            for e in ev["entries"].as_array().into_iter().flatten() {
                if e["compose_acceptance"] != "key-continuity" {
                    continue;
                }
                let which = match e["index"].as_u64() {
                    Some(i) if e["role"] == "model" => format!("model_attestations[{i}]"),
                    _ => "gateway_attestation".to_string(),
                };
                let hash = e["compose_hash"].as_str().unwrap_or("?");
                out.push(format!("{model} {which} compose {hash}"));
            }
        }
        out
    }

    /// Entries accepted because the user trusts their compose hash: per
    /// entry, the model whose report held it, its role and the hash.
    pub fn user_trusted(&self) -> Vec<(String, Role, [u8; 32])> {
        let mut out = vec![];
        for ev in &self.evidence {
            let model = ev["model"].as_str().unwrap_or("?");
            for e in ev["entries"].as_array().into_iter().flatten() {
                if e["compose_acceptance"] != "user-trusted" {
                    continue;
                }
                let role = if e["role"] == "model" {
                    Role::Model
                } else {
                    Role::Gateway
                };
                let Some(hash) = e["compose_hash"]
                    .as_str()
                    .and_then(|h| report::hex32(h).ok())
                else {
                    continue;
                };
                out.push((model.to_string(), role, hash));
            }
        }
        out
    }
}

/// The signing keys a session attested at launch, under the full policy.
/// Re-attestation under `Pinned` accepts an unpinned compose for an entry
/// whose quote binds one of these keys: NEAR AI instances of a model share
/// one signing key across builds, so a mid-session redeploy keeps its key
/// while its compose hash changes (issue #25). Empty at launch, so a new
/// session is always strictly pinned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Continuity {
    pub model_keys: BTreeMap<String, BTreeSet<[u8; 32]>>,
    pub gateway_keys: BTreeSet<[u8; 32]>,
}

impl Continuity {
    pub fn from_attested(a: &Attested) -> Self {
        Self {
            model_keys: a.keys.clone(),
            gateway_keys: a.gateway_keys.clone(),
        }
    }

    fn vouches_for_model(&self, model: &str, key: &[u8; 32]) -> bool {
        self.model_keys
            .get(model)
            .is_some_and(|keys| keys.contains(key))
    }
}

pub type Nonce = Arc<dyn Fn() -> [u8; 32] + Send + Sync>;

/// A compose that nothing trusts for its role, under `--compose-policy
/// pinned` without key continuity. Verified for that entry only: its TDX
/// quote, TCB policy, report_data binding, and that mr_config_id commits to
/// the compose. Not verified: its GPU evidence, or any later entry, so a
/// caller that trusts the hash must attest again in full.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotTrusted {
    /// The model whose report held the entry.
    pub model: String,
    pub role: Role,
    pub hash: [u8; 32],
    /// The entry's `info.app_name`, when it is a string. NEAR AI's label:
    /// no quote binds it.
    pub app_name: Option<String>,
    /// The refusal's full text, as [`AttestationFailure::message`] returns it.
    pub message: String,
}

/// A launch can recover from an explicit Cloud credential rejection, and may
/// offer to trust a compose that nothing trusts.
#[derive(Debug)]
pub enum AttestationFailure {
    CredentialRefused { model: String },
    ComposeNotTrusted(NotTrusted),
    Other(String),
}

impl AttestationFailure {
    pub fn message(self) -> String {
        match self {
            Self::CredentialRefused { model } => format!("model {model}: {CREDENTIAL_REFUSED}"),
            Self::ComposeNotTrusted(nt) => nt.message,
            Self::Other(message) => message,
        }
    }
}

/// Why one model's report was refused, before the model is named.
#[derive(Debug)]
enum ModelError {
    /// `message` carries the entry's prefix (`gateway: `,
    /// `model_attestations[i]: `) and the compose refusal text.
    NotTrusted {
        role: Role,
        hash: [u8; 32],
        app_name: Option<String>,
        message: String,
    },
    Other(String),
}

impl ModelError {
    fn prefixed(self, prefix: &str) -> Self {
        match self {
            Self::NotTrusted {
                role,
                hash,
                app_name,
                message,
            } => Self::NotTrusted {
                role,
                hash,
                app_name,
                message: format!("{prefix}{message}"),
            },
            Self::Other(message) => Self::Other(format!("{prefix}{message}")),
        }
    }
}

impl From<String> for ModelError {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

impl From<&str> for ModelError {
    fn from(message: &str) -> Self {
        Self::Other(message.to_string())
    }
}

/// Holds the API key, so it has no `Debug`.
pub struct Attestor {
    pub http: Arc<dyn Http>,
    pub clock: Arc<dyn Clock>,
    pub quotes: Arc<dyn QuoteVerifier>,
    pub snp: Arc<dyn snp::SnpVerifier>,
    pub gpus: Arc<dyn GpuVerifier>,
    pub base_url: String,
    /// Sent as the bearer on the report fetch when present. Cloud requires
    /// a valid API key for authenticated attestation-report routes.
    pub key: Option<HostSecret>,
    pub models: Vec<String>,
    pub options: AttestOptions,
    pub policy: Policy,
    /// Keys already attested this session; empty for a launch.
    pub continuity: Continuity,
    pub nonce: Nonce,
}

fn urandom_nonce() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    hex::decode_to_slice(crate::protocol::random_hex(32), &mut nonce)
        .expect("random_hex yields 64 hex digits");
    nonce
}

impl Attestor {
    /// BlockingHttp, SystemClock, PcsQuoteVerifier, NrasGpuVerifier, and
    /// /dev/urandom nonces, with `near`'s API base and pinned policy (one
    /// value, so the two cannot be mixed), and `feed`'s endorsements and
    /// revocations merged in. `feed` must be a document verified for `near`.
    /// `trusted` is the user-trusted set for `near`, checked after pins and
    /// endorsements.
    ///
    /// `BlockingHttp` must not run on a Tokio runtime thread: call `attest`
    /// from a plain thread.
    pub fn real(
        near: crate::inference::NearEnvironment,
        key: Option<HostSecret>,
        models: &[String],
        options: AttestOptions,
        feed: Option<&feed::FeedDocument>,
        trusted: &BTreeMap<[u8; 32], Role>,
    ) -> Result<Attestor, String> {
        let mut policy = load_policy(policy_json(near))?;
        if let Some(doc) = feed {
            if doc.environment != near {
                return Err(format!(
                    "the attestation policy feed document is for {}, not {}",
                    feed::environment_name(doc.environment),
                    feed::environment_name(near)
                ));
            }
            feed::merge(&mut policy, doc);
        }
        policy.user_trusted = trusted.clone();
        let http: Arc<dyn Http> = Arc::new(BlockingHttp::new()?);
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        Ok(Attestor {
            quotes: Arc::new(PcsQuoteVerifier { http: http.clone() }),
            snp: Arc::new(snp::KdsSnpVerifier::new(http.clone())),
            gpus: Arc::new(NrasGpuVerifier {
                http: http.clone(),
                clock: clock.clone(),
            }),
            http,
            clock,
            base_url: near.base_url().into(),
            key,
            models: models.to_vec(),
            options,
            policy,
            continuity: Continuity::default(),
            nonce: Arc::new(urandom_nonce),
        })
    }

    /// For re-attestation: see [`Continuity`].
    pub fn with_continuity(mut self, continuity: Continuity) -> Self {
        self.continuity = continuity;
        self
    }

    /// Attests every allowed model, each with its own request and nonce.
    pub fn attest(&self) -> Result<Attested, String> {
        self.attest_for_launch()
            .map_err(AttestationFailure::message)
    }

    pub fn attest_for_launch(&self) -> Result<Attested, AttestationFailure> {
        if self.models.is_empty() {
            return Err(AttestationFailure::Other(
                "attestation: no models to attest".into(),
            ));
        }
        let mut all = Attested::default();
        for model in &self.models {
            let attested = self.attest_model(model).map_err(|error| match error {
                ModelError::NotTrusted {
                    role,
                    hash,
                    app_name,
                    message,
                } => AttestationFailure::ComposeNotTrusted(NotTrusted {
                    model: model.clone(),
                    role,
                    hash,
                    app_name,
                    message: format!("model {model}: {message}"),
                }),
                ModelError::Other(error) if error == CREDENTIAL_REFUSED => {
                    AttestationFailure::CredentialRefused {
                        model: model.clone(),
                    }
                }
                ModelError::Other(error) => {
                    AttestationFailure::Other(format!("model {model}: {error}"))
                }
            })?;
            all.merge(attested);
        }
        Ok(all)
    }

    fn attest_model(&self, model: &str) -> Result<Attested, ModelError> {
        let nonce = (self.nonce)();
        let nonce_hex = hex::encode(nonce);
        let url = report::report_url(&self.base_url, model, &nonce);
        let resp = self
            .http
            .get(&url, self.key.as_ref())
            .map_err(|e| format!("attestation report request failed: {e}"))?;
        if resp.status != 200 {
            if crate::sponsored::rejection(resp.status, &resp.body).is_some() {
                return Err(CREDENTIAL_REFUSED.into());
            }
            return Err(format!("attestation report returned HTTP {}", resp.status).into());
        }
        let raw = std::str::from_utf8(&resp.body)
            .map_err(|_| "attestation report is not UTF-8".to_string())?;
        let parsed: ReportResponse = serde_json::from_str(raw)
            .map_err(|e| format!("attestation report is not a valid report: {e}"))?;
        let gateway = parsed
            .gateway_attestation
            .as_ref()
            .ok_or("attestation report has no gateway_attestation")?;
        let gateway_fp = gateway
            .tls_cert_fingerprint
            .as_deref()
            .ok_or("gateway_attestation has no tls_cert_fingerprint")?;
        let entries = parsed
            .model_attestations
            .as_deref()
            .filter(|m| !m.is_empty())
            .ok_or("attestation report has no model_attestations")?;

        let mut out = Attested::default();
        out.fingerprints.insert(
            report::hex32(gateway_fp).map_err(|e| format!("gateway tls_cert_fingerprint: {e}"))?,
        );
        let mut entry_records = vec![];
        // Only an ed25519 gateway attests a key that can vouch for it; the
        // quote binds signing_address (check_report_data) before compose.
        let gateway_continued = gateway.signing_algo == "ed25519"
            && report::hex32(&gateway.signing_address)
                .is_ok_and(|k| self.continuity.gateway_keys.contains(&k));
        let mut record = self
            .check_quote(gateway, &nonce, Role::Gateway, gateway_continued)
            .map_err(|e| e.prefixed("gateway: "))?;
        // Only after every gateway check passed. NEAR AI production signs
        // receipts with an ed25519 gateway key; any other algorithm pins
        // TLS only and attests no receipt key.
        let gateway_key = if gateway.signing_algo == "ed25519" {
            Some(
                report::hex32(&gateway.signing_address)
                    .map_err(|e| format!("gateway: ed25519 signing_address: {e}"))?,
            )
        } else {
            None
        };
        record.insert("role".into(), "gateway".into());
        if let Some(key) = gateway_key {
            record.insert("signing_key".into(), hex::encode(key).into());
        }
        entry_records.push(Value::Object(record));

        let keys = out.keys.entry(model.to_string()).or_default();
        for (i, entry) in entries.iter().enumerate() {
            let at = |e: String| format!("model_attestations[{i}]: {e}");
            // Evidence for another model is not evidence for this one. NEAR
            // AI may omit the field; that is accepted until check 6.
            if let Some(name) = entry.model_name.as_deref()
                && name != model
            {
                return Err(at(format!(
                    "model_name {name:?} is not the requested model {model:?}"
                ))
                .into());
            }
            let key = report::ed25519_key(entry).map_err(at)?;
            let continued = self.continuity.vouches_for_model(model, &key);
            let mut record = self
                .check_quote(entry, &nonce, Role::Model, continued)
                .map_err(|e| e.prefixed(&format!("model_attestations[{i}]: ")))?;
            let payload = entry
                .nvidia_payload
                .as_deref()
                .ok_or_else(|| at("no nvidia_payload (GPU evidence)".into()))?;
            let verdict = self
                .gpus
                .verify(payload, &nonce_hex)
                .map_err(|e| at(format!("GPU attestation: {e}")))?;
            if !verdict.overall {
                return Err(at("GPU attestation: NRAS overall verdict is not true".into()).into());
            }
            if let Some(fp) = entry.tls_cert_fingerprint.as_deref() {
                out.fingerprints.insert(
                    report::hex32(fp).map_err(|e| at(format!("tls_cert_fingerprint: {e}")))?,
                );
            }
            keys.insert(key);
            record.insert("role".into(), "model".into());
            record.insert("index".into(), i.into());
            record.insert("signing_key".into(), hex::encode(key).into());
            record.insert("gpu_kid".into(), verdict.kid.into());
            record.insert("gpu_overall".into(), verdict.overall.into());
            entry_records.push(Value::Object(record));
        }
        // Every model entry passed too: the report is accepted whole.
        out.gateway_keys.extend(gateway_key);
        out.evidence.push(json!({
            "base_url": self.base_url,
            "model": model,
            "nonce": nonce_hex,
            "report": raw,
            "entries": entry_records,
        }));
        Ok(out)
    }

    /// The checks every entry carries: CPU TEE evidence (TDX quote or AMD
    /// SEV-SNP report), TCB policy, report_data, and compose for `role`.
    /// `continued`: the entry's signing key is in [`Continuity`]; it counts
    /// only once report_data has bound that key. Returns the entry's evidence
    /// record.
    fn check_quote(
        &self,
        e: &Evidence,
        nonce: &[u8; 32],
        role: Role,
        continued: bool,
    ) -> Result<serde_json::Map<String, Value>, ModelError> {
        if let Some(raw_dstack) = e.dstack_attestation.as_deref() {
            return match snp::decode_dstack_attestation(raw_dstack)? {
                snp::DstackEvidence::Tdx { quote } => {
                    self.verify_tdx(&quote, e, nonce, role, continued)
                }
                snp::DstackEvidence::SevSnp(snp_ev) => {
                    self.verify_sev_snp(&snp_ev, e, nonce, role, continued)
                }
            };
        }
        if !e.intel_quote.is_empty() {
            let quote = hex::decode(&e.intel_quote)
                .map_err(|_| "TDX quote (intel_quote) is not hex".to_string())?;
            return self.verify_tdx(&quote, e, nonce, role, continued);
        }
        Err("entry has no CPU TEE evidence (neither dstack_attestation nor intel_quote)".into())
    }

    fn verify_tdx(
        &self,
        quote: &[u8],
        e: &Evidence,
        nonce: &[u8; 32],
        role: Role,
        continued: bool,
    ) -> Result<serde_json::Map<String, Value>, ModelError> {
        let claims = self
            .quotes
            .verify(quote, self.clock.now_unix())
            .map_err(|err| format!("TDX quote: {err}"))?;
        let acceptance = tcb_policy(&claims.tcb_status, self.options.allow_tcb_out_of_date)?;
        report::check_report_data(&claims.report_data, e, nonce)?;
        let compose = report::app_compose(e.info.as_ref())?;
        let (hash, compose_acceptance, compose_match) = report::check_compose(
            &claims.mr_config_id,
            &compose,
            &self.policy,
            role,
            self.options.compose_policy,
            continued,
        )
        .map_err(|err| map_compose_err(e, err))?;
        let mut m = serde_json::Map::new();
        m.insert("tee".into(), "tdx".into());
        m.insert("tcb_status".into(), claims.tcb_status.into());
        m.insert("advisory_ids".into(), claims.advisory_ids.into());
        m.insert(
            "tcb_acceptance".into(),
            serde_json::to_value(acceptance).unwrap_or(Value::Null),
        );
        insert_compose_fields(&mut m, hash, compose_acceptance, compose_match, self.policy.feed_version);
        Ok(m)
    }

    fn verify_sev_snp(
        &self,
        snp_ev: &snp::DstackSnpEvidence,
        e: &Evidence,
        nonce: &[u8; 32],
        role: Role,
        continued: bool,
    ) -> Result<serde_json::Map<String, Value>, ModelError> {
        let claims = self
            .snp
            .verify(snp_ev, self.clock.now_unix())
            .map_err(|err| format!("SEV-SNP report: {err}"))?;
        report::check_report_data(&claims.report_data, e, nonce)?;
        let compose = report::app_compose(e.info.as_ref())?;
        let (hash, compose_acceptance, compose_match) = report::check_compose_hash(
            &claims.compose_hash,
            &compose,
            &self.policy,
            role,
            self.options.compose_policy,
            continued,
        )
        .map_err(|err| map_compose_err(e, err))?;
        let mut m = serde_json::Map::new();
        m.insert("tee".into(), "sev-snp".into());
        m.insert("snp_product".into(), claims.product.into());
        m.insert("snp_measurement".into(), hex::encode(claims.measurement).into());
        m.insert(
            "snp_tcb".into(),
            serde_json::to_value(&claims.reported_tcb).unwrap_or(Value::Null),
        );
        insert_compose_fields(&mut m, hash, compose_acceptance, compose_match, self.policy.feed_version);
        Ok(m)
    }
}

fn map_compose_err(e: &Evidence, err: report::ComposeError) -> ModelError {
    match err {
        report::ComposeError::NotTrusted {
            role,
            hash,
            message,
        } => ModelError::NotTrusted {
            role,
            hash,
            app_name: e
                .info
                .as_ref()
                .and_then(|i| i.get("app_name"))
                .and_then(Value::as_str)
                .map(str::to_string),
            message,
        },
        report::ComposeError::Other(message) => ModelError::Other(message),
    }
}

fn insert_compose_fields(
    m: &mut serde_json::Map<String, Value>,
    hash: [u8; 32],
    compose_acceptance: report::ComposeAcceptance,
    compose_match: Option<Match>,
    feed_version: Option<u64>,
) {
    m.insert("compose_hash".into(), hex::encode(hash).into());
    m.insert(
        "compose_acceptance".into(),
        compose_acceptance.as_str().into(),
    );
    if let Some(m_) = compose_match {
        m.insert("compose_match".into(), m_.as_str().into());
    }
    if let Some(v) = feed_version {
        m.insert("feed_version".into(), v.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attest::http::{FakeHttp, FixedClock, HttpResponse};
    use crate::attest::nras::{GpuVerdict, GpuVerifier};
    use crate::attest::report::{report_url, tests::sha};
    use crate::attest::tdx::{QuoteVerifier, TdxClaims};
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU8, Ordering};

    const BASE: &str = "https://near.test/v1";
    const DUMMY_KEY: &str = "rts-dummy-key-never-send-to-a-provider";
    const COMPOSE: &str = "services:\n  model: {}\n";
    const OTHER_COMPOSE: &str = "services:\n  other: {}\n";
    const GW_COMPOSE: &str = "services:\n  gateway: {}\n";
    const KEY: [u8; 32] = [0x11; 32];
    const FP: [u8; 32] = [0x22; 32];
    const GW_ADDR: [u8; 20] = [0x33; 20];
    const GW_KEY: [u8; 32] = [0x55; 32];
    const PAYLOAD: &str = "{\"nonce\":\"n\"}";

    struct FakeQuotes(HashMap<Vec<u8>, Result<TdxClaims, String>>);
    impl QuoteVerifier for FakeQuotes {
        fn verify(&self, quote: &[u8], _now: u64) -> Result<TdxClaims, String> {
            self.0
                .get(quote)
                .cloned()
                .unwrap_or_else(|| Err("unknown quote".into()))
        }
    }

    struct FakeGpu {
        result: Result<GpuVerdict, String>,
        seen: Mutex<Vec<(String, String)>>,
    }
    impl GpuVerifier for FakeGpu {
        fn verify(&self, payload: &str, nonce_hex: &str) -> Result<GpuVerdict, String> {
            self.seen
                .lock()
                .unwrap()
                .push((payload.into(), nonce_hex.into()));
            self.result.clone()
        }
    }

    fn mr_config(compose: &str) -> [u8; 48] {
        let mut mr = [0u8; 48];
        mr[0] = 1;
        mr[1..33].copy_from_slice(&sha(&[compose.as_bytes()]));
        mr
    }

    fn claims(first: [u8; 32], nonce: [u8; 32], compose: &str) -> TdxClaims {
        let mut report_data = [0u8; 64];
        report_data[..32].copy_from_slice(&first);
        report_data[32..].copy_from_slice(&nonce);
        TdxClaims {
            tcb_status: "UpToDate".into(),
            advisory_ids: vec![],
            report_data,
            mr_config_id: mr_config(compose),
        }
    }

    fn info(compose: &str) -> serde_json::Value {
        serde_json::json!({ "tcb_info": serde_json::json!({ "app_compose": compose }).to_string() })
    }

    /// One model's good report and the claims its quotes verify to.
    struct Case {
        report: serde_json::Value,
        gw: TdxClaims,
        m0: TdxClaims,
        status: u16,
        body: Option<Vec<u8>>,
        quote_err: Option<String>,
        gw_quote_err: Option<String>,
        gpu: Result<GpuVerdict, String>,
        options: AttestOptions,
        policy: Policy,
        keyless: bool,
        continuity: Continuity,
    }

    impl Case {
        fn good(nonce: [u8; 32]) -> Case {
            Case {
                report: serde_json::json!({
                    "gateway_attestation": {
                        "intel_quote": hex::encode(b"gw"),
                        "signing_address": format!("0x{}", hex::encode(GW_ADDR)),
                        "signing_algo": "ecdsa",
                        "tls_cert_fingerprint": hex::encode(FP),
                        "info": info(GW_COMPOSE),
                    },
                    "model_attestations": [{
                        "intel_quote": hex::encode(b"m0"),
                        "signing_address": hex::encode(KEY),
                        "signing_algo": "ed25519",
                        "nvidia_payload": PAYLOAD,
                        "info": info(COMPOSE),
                        "model_name": "m",
                    }],
                }),
                gw: claims(sha(&[&GW_ADDR, &FP]), nonce, GW_COMPOSE),
                m0: claims(KEY, nonce, COMPOSE),
                status: 200,
                body: None,
                quote_err: None,
                gw_quote_err: None,
                gpu: Ok(GpuVerdict {
                    kid: "kid-1".into(),
                    overall: true,
                }),
                options: AttestOptions::default(),
                policy: Policy {
                    pinned: BTreeMap::from([
                        (sha(&[COMPOSE.as_bytes()]), Role::Model),
                        (sha(&[GW_COMPOSE.as_bytes()]), Role::Gateway),
                    ]),
                    ..Policy::default()
                },
                keyless: false,
                continuity: Continuity::default(),
            }
        }
    }

    struct Run {
        result: Result<Attested, String>,
        http: Arc<FakeHttp>,
        gpu: Arc<FakeGpu>,
    }

    fn counter_nonce() -> Nonce {
        let n = Arc::new(AtomicU8::new(0));
        Arc::new(move || [n.fetch_add(1, Ordering::SeqCst) + 1; 32])
    }

    /// Routes each model's report under its own nonce; quote bytes are per
    /// model (`gw-<model>`, `m0-<model>`) so their claims can differ.
    fn run_cases(models: &[&str], cases: Vec<Case>) -> Run {
        let (attestor, http, gpu) = attestor_for(models, cases);
        Run {
            result: attestor.attest(),
            http,
            gpu,
        }
    }

    /// The attestor `run_cases` runs, for a test that needs
    /// `attest_for_launch`'s typed failure.
    fn attestor_for(models: &[&str], cases: Vec<Case>) -> (Attestor, Arc<FakeHttp>, Arc<FakeGpu>) {
        let http = FakeHttp::new();
        let mut quotes = HashMap::new();
        let first = &cases[0];
        for (i, (model, case)) in models.iter().zip(&cases).enumerate() {
            let nonce = [i as u8 + 1; 32];
            let body = case
                .body
                .clone()
                .unwrap_or_else(|| serde_json::to_vec(&case.report).unwrap());
            http.route(
                "GET",
                &report_url(BASE, model, &nonce),
                HttpResponse {
                    status: case.status,
                    headers: vec![],
                    body,
                },
            );
            quotes.insert(
                format!("gw-{model}").into_bytes(),
                case.gw_quote_err
                    .clone()
                    .map_or_else(|| Ok(case.gw.clone()), Err),
            );
            quotes.insert(
                format!("m0-{model}").into_bytes(),
                case.quote_err
                    .clone()
                    .map_or_else(|| Ok(case.m0.clone()), Err),
            );
        }
        let gpu = Arc::new(FakeGpu {
            result: first.gpu.clone(),
            seen: Mutex::new(vec![]),
        });
        let attestor = Attestor {
            http: http.clone(),
            clock: Arc::new(FixedClock(1_800_000_000)),
            quotes: Arc::new(FakeQuotes(quotes)),
            snp: Arc::new(snp::KdsSnpVerifier::new(http.clone())),
            gpus: gpu.clone(),
            base_url: BASE.into(),
            key: (!first.keyless).then(|| DUMMY_KEY.to_string().into()),
            models: models.iter().map(|m| m.to_string()).collect(),
            options: first.options,
            policy: first.policy.clone(),
            continuity: first.continuity.clone(),
            nonce: counter_nonce(),
        };
        (attestor, http, gpu)
    }

    fn for_model(mut case: Case, model: &str) -> Case {
        let r = &mut case.report;
        if let Some(gw) = r
            .get_mut("gateway_attestation")
            .and_then(|g| g.as_object_mut())
        {
            gw.insert(
                "intel_quote".into(),
                hex::encode(format!("gw-{model}")).into(),
            );
        }
        if let Some(ms) = r
            .get_mut("model_attestations")
            .and_then(|m| m.as_array_mut())
        {
            for m in ms {
                if let Some(m) = m.as_object_mut() {
                    m.insert(
                        "intel_quote".into(),
                        hex::encode(format!("m0-{model}")).into(),
                    );
                    // Only the fixture's default; a tampered name stays.
                    if m.get("model_name").and_then(|n| n.as_str()) == Some("m") {
                        m.insert("model_name".into(), (*model).into());
                    }
                }
            }
        }
        case
    }

    fn run_one(case: Case) -> Run {
        run_cases(&["m"], vec![for_model(case, "m")])
    }

    fn launch_one(case: Case) -> Result<Attested, AttestationFailure> {
        attestor_for(&["m"], vec![for_model(case, "m")])
            .0
            .attest_for_launch()
    }

    /// Production serves the report without an API key, so attestation can
    /// run keyless; it still verifies, and no bearer is sent.
    #[test]
    fn only_recognized_credential_refusals_are_reported_for_prelaunch_handoff() {
        for (status, kind, recognized) in [
            (401, "invalid_api_key", true),
            (402, "api_key_limit_exceeded", true),
            (402, "no_credits", true),
            (401, "unknown", false),
            (402, "unknown", false),
            (503, "no_credits", false),
        ] {
            let mut case = Case::good([1; 32]);
            case.status = status;
            case.report = serde_json::json!({"error":{"type":kind}});
            let error = run_one(case).result.unwrap_err();
            assert_eq!(
                error.ends_with(CREDENTIAL_REFUSED),
                recognized,
                "{status} {kind}: {error}"
            );
        }
        let mut case = Case::good([1; 32]);
        case.status = 401;
        case.report = serde_json::json!({"unexpected": "response"});
        assert!(
            !run_one(case)
                .result
                .unwrap_err()
                .ends_with(CREDENTIAL_REFUSED)
        );
    }

    #[test]
    fn a_keyless_attestor_fetches_the_report_without_a_bearer() {
        let mut case = Case::good([1; 32]);
        case.keyless = true;
        let run = run_one(case);
        assert_eq!(run.result.unwrap().fingerprints, BTreeSet::from([FP]));
        assert_eq!(run.http.bearers(), vec![false]);
    }

    #[test]
    fn a_good_report_yields_the_fingerprint_and_model_keys() {
        let run = run_one(Case::good([1; 32]));
        let a = run.result.unwrap();
        assert_eq!(a.fingerprints, BTreeSet::from([FP]));
        assert_eq!(
            a.keys,
            BTreeMap::from([("m".to_string(), BTreeSet::from([KEY]))])
        );
        assert_eq!(
            run.http.calls(),
            vec![format!("GET {}", report_url(BASE, "m", &[1; 32]))]
        );
        assert_eq!(run.http.bearers(), vec![true]);
        // An ecdsa gateway pins TLS only; it attests no receipt key.
        assert!(a.gateway_keys.is_empty(), "{:?}", a.gateway_keys);
        assert_eq!(
            *run.gpu.seen.lock().unwrap(),
            vec![(PAYLOAD.to_string(), hex::encode([1u8; 32]))]
        );
        assert_eq!(a.evidence.len(), 1);
        let ev = a.evidence[0].to_string();
        assert!(ev.contains(&hex::encode([1u8; 32])), "{ev}");
        assert!(ev.contains("kid-1") && ev.contains("UpToDate"), "{ev}");
        assert!(!ev.contains(DUMMY_KEY));
    }

    #[test]
    fn every_allowed_model_gets_its_own_request_and_nonce() {
        let run = run_cases(
            &["m", "n"],
            vec![
                for_model(Case::good([1; 32]), "m"),
                for_model(Case::good([2; 32]), "n"),
            ],
        );
        let a = run.result.unwrap();
        assert_eq!(
            run.http.calls(),
            vec![
                format!("GET {}", report_url(BASE, "m", &[1; 32])),
                format!("GET {}", report_url(BASE, "n", &[2; 32])),
            ]
        );
        assert_eq!(a.keys.keys().cloned().collect::<Vec<_>>(), vec!["m", "n"]);
        let nonces: Vec<String> = run
            .gpu
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|(_, n)| n.clone())
            .collect();
        assert_eq!(nonces, vec![hex::encode([1u8; 32]), hex::encode([2u8; 32])]);
        assert_eq!(a.evidence.len(), 2);
    }

    #[test]
    fn each_tampered_report_is_refused() {
        type Mutate = Box<dyn Fn(&mut Case)>;
        fn gw(c: &mut Case) -> &mut serde_json::Map<String, serde_json::Value> {
            c.report["gateway_attestation"].as_object_mut().unwrap()
        }
        fn m0(c: &mut Case) -> &mut serde_json::Map<String, serde_json::Value> {
            c.report["model_attestations"][0].as_object_mut().unwrap()
        }
        let cases: Vec<(&str, Mutate)> = vec![
            (
                "gateway_attestation",
                Box::new(|c| {
                    c.report
                        .as_object_mut()
                        .unwrap()
                        .remove("gateway_attestation");
                }),
            ),
            (
                "tls_cert_fingerprint",
                Box::new(|c| {
                    gw(c).remove("tls_cert_fingerprint");
                }),
            ),
            (
                "model_attestations",
                Box::new(|c| {
                    c.report["model_attestations"] = serde_json::json!([]);
                }),
            ),
            (
                "model_attestations",
                Box::new(|c| {
                    c.report
                        .as_object_mut()
                        .unwrap()
                        .remove("model_attestations");
                }),
            ),
            (
                "TDX quote",
                Box::new(|c| c.quote_err = Some("bad signature".into())),
            ),
            ("nonce", Box::new(|c| c.m0.report_data[40] ^= 1)),
            ("nonce", Box::new(|c| c.gw.report_data[63] ^= 1)),
            (
                "does not bind",
                Box::new(|c| {
                    c.gw.report_data[..32].copy_from_slice(&sha(&[&GW_ADDR, &[0x44; 32]]))
                }),
            ),
            ("does not bind", Box::new(|c| c.m0.report_data[0] ^= 1)),
            (
                "--allow-tcb-out-of-date",
                Box::new(|c| c.m0.tcb_status = "OutOfDate".into()),
            ),
            (
                "--allow-tcb-out-of-date",
                Box::new(|c| c.gw.tcb_status = "OutOfDate".into()),
            ),
            ("Revoked", Box::new(|c| c.gw.tcb_status = "Revoked".into())),
            (
                "ConfigurationNeeded",
                Box::new(|c| c.m0.tcb_status = "ConfigurationNeeded".into()),
            ),
            (
                "TDRelaunchAdvised",
                Box::new(|c| c.gw.tcb_status = "TDRelaunchAdvised".into()),
            ),
            ("mr_config_id", Box::new(|c| c.m0.mr_config_id[0] = 2)),
            (
                "mr_config_id",
                Box::new(|c| c.gw.mr_config_id = mr_config(OTHER_COMPOSE)),
            ),
            (
                "attestation-policy.json",
                Box::new(|c| {
                    c.gw.mr_config_id = mr_config(OTHER_COMPOSE);
                    gw(c).insert("info".into(), info(OTHER_COMPOSE));
                }),
            ),
            (
                "app_compose",
                Box::new(|c| {
                    m0(c).remove("info");
                }),
            ),
            (
                "GPU",
                Box::new(|c| c.gpu = Err("NRAS verdict: false".into())),
            ),
            (
                "GPU",
                Box::new(|c| {
                    c.gpu = Ok(GpuVerdict {
                        kid: "k".into(),
                        overall: false,
                    })
                }),
            ),
            (
                "nvidia_payload",
                Box::new(|c| {
                    m0(c).remove("nvidia_payload");
                }),
            ),
            (
                "ed25519",
                Box::new(|c| {
                    m0(c).insert("signing_algo".into(), "ecdsa".into());
                }),
            ),
            (
                "model_name \"other-model\" is not the requested model \"m\"",
                Box::new(|c| {
                    m0(c).insert("model_name".into(), "other-model".into());
                }),
            ),
            ("HTTP 401", Box::new(|c| c.status = 401)),
            (
                "report",
                Box::new(|c| c.body = Some(b"<html>not json</html>".to_vec())),
            ),
        ];
        for (phrase, mutate) in cases {
            let mut case = Case::good([1; 32]);
            mutate(&mut case);
            let err = run_one(case).result.unwrap_err();
            assert!(err.contains(phrase), "expected {phrase:?} in {err:?}");
            assert!(
                err.contains("model m"),
                "error does not name the model: {err}"
            );
            assert!(!err.contains(DUMMY_KEY), "key leaked into {err}");
        }
    }

    /// A good report whose gateway signs with ed25519, as production does.
    fn ed25519_gateway(nonce: [u8; 32]) -> Case {
        let mut case = Case::good(nonce);
        let gw = case.report["gateway_attestation"].as_object_mut().unwrap();
        gw.insert("signing_address".into(), hex::encode(GW_KEY).into());
        gw.insert("signing_algo".into(), "ed25519".into());
        case.gw = claims(sha(&[&GW_KEY, &FP]), nonce, GW_COMPOSE);
        case
    }

    #[test]
    fn an_ed25519_gateway_that_passes_every_check_yields_its_key() {
        let a = run_one(ed25519_gateway([1; 32])).result.unwrap();
        assert_eq!(a.gateway_keys, BTreeSet::from([GW_KEY]));
        // The gateway key is not a model key.
        assert_eq!(
            a.keys,
            BTreeMap::from([("m".to_string(), BTreeSet::from([KEY]))])
        );
        let gw = &a.evidence[0]["entries"][0];
        assert_eq!(gw["role"], "gateway");
        assert_eq!(gw["signing_key"], hex::encode(GW_KEY));
    }

    /// The gateway key is accepted only from an entry that passed every
    /// check: any failed check refuses the whole report, so no key escapes.
    #[test]
    fn a_gateway_key_from_a_report_that_failed_a_check_is_not_accepted() {
        type Mutate = Box<dyn Fn(&mut Case)>;
        let cases: Vec<(&str, Mutate)> = vec![
            ("does not bind", Box::new(|c| c.gw.report_data[0] ^= 1)),
            ("nonce", Box::new(|c| c.gw.report_data[63] ^= 1)),
            (
                "TDX quote",
                Box::new(|c| c.gw_quote_err = Some("bad signature".into())),
            ),
            ("Revoked", Box::new(|c| c.gw.tcb_status = "Revoked".into())),
            (
                "--allow-tcb-out-of-date",
                Box::new(|c| c.gw.tcb_status = "OutOfDate".into()),
            ),
            (
                "attestation-policy.json",
                Box::new(|c| {
                    c.gw.mr_config_id = mr_config(OTHER_COMPOSE);
                    c.report["gateway_attestation"]
                        .as_object_mut()
                        .unwrap()
                        .insert("info".into(), info(OTHER_COMPOSE));
                }),
            ),
            (
                "signing_address",
                Box::new(|c| {
                    // A 31-byte key the quote binds is still refused.
                    c.gw = claims(sha(&[&[0x55; 31], &FP]), [1; 32], GW_COMPOSE);
                    c.report["gateway_attestation"]
                        .as_object_mut()
                        .unwrap()
                        .insert("signing_address".into(), "55".repeat(31).into());
                }),
            ),
            // A later model entry failing refuses the gateway key too.
            (
                "GPU",
                Box::new(|c| c.gpu = Err("NRAS verdict: false".into())),
            ),
        ];
        for (phrase, mutate) in cases {
            let mut case = ed25519_gateway([1; 32]);
            mutate(&mut case);
            let err = run_one(case).result.unwrap_err();
            assert!(err.contains(phrase), "expected {phrase:?} in {err:?}");
            assert!(err.contains("model m"), "{err}");
        }
    }

    /// `model_name` is checked when present; NEAR AI may omit it, so its
    /// absence is not refused until check 6 confirms the field.
    #[test]
    fn an_entry_without_model_name_is_accepted() {
        let mut case = Case::good([1; 32]);
        case.report["model_attestations"][0]
            .as_object_mut()
            .unwrap()
            .remove("model_name");
        assert!(run_one(case).result.is_ok());
    }

    #[test]
    fn the_overrides_accept_out_of_date_and_unpinned_compose() {
        let mut case = Case::good([1; 32]);
        case.m0.tcb_status = "OutOfDate".into();
        case.policy = Policy::default();
        case.options = AttestOptions {
            allow_tcb_out_of_date: true,
            compose_policy: ComposePolicy::MrConfigOnly,
            allow_unattested_provider: false,
        };
        let a = run_one(case).result.unwrap();
        let ev = a.evidence[0].to_string();
        assert!(ev.contains("\"OutOfDate\""), "{ev}");
        assert!(
            ev.contains(&hex::encode(sha(&[COMPOSE.as_bytes()]))),
            "{ev}"
        );
    }

    /// A redeploy: the entry's compose is not pinned (`OTHER_COMPOSE`).
    fn redeployed_model(mut case: Case) -> Case {
        case.m0.mr_config_id = mr_config(OTHER_COMPOSE);
        case.report["model_attestations"][0]
            .as_object_mut()
            .unwrap()
            .insert("info".into(), info(OTHER_COMPOSE));
        case
    }

    fn redeployed_gateway(mut case: Case) -> Case {
        case.gw.mr_config_id = mr_config(OTHER_COMPOSE);
        case.report["gateway_attestation"]
            .as_object_mut()
            .unwrap()
            .insert("info".into(), info(OTHER_COMPOSE));
        case
    }

    fn continuity(model: &str, keys: &[[u8; 32]], gateway: &[[u8; 32]]) -> Continuity {
        Continuity {
            model_keys: BTreeMap::from([(model.to_string(), keys.iter().copied().collect())]),
            gateway_keys: gateway.iter().copied().collect(),
        }
    }

    /// Issue #25: NEAR redeploys a model to a new build mid-session. The new
    /// compose is not pinned, but the instance holds the signing key the
    /// session already attested from a pinned build, so re-attestation keeps
    /// the session alive and records why it accepted the compose.
    #[test]
    fn a_redeployed_model_holding_an_attested_key_is_accepted_by_key_continuity() {
        let mut case = redeployed_model(Case::good([1; 32]));
        case.continuity = continuity("m", &[KEY], &[]);
        let a = run_one(case).result.unwrap();
        assert_eq!(
            a.keys,
            BTreeMap::from([("m".to_string(), BTreeSet::from([KEY]))])
        );
        assert_eq!(a.fingerprints, BTreeSet::from([FP]));
        let entries = &a.evidence[0]["entries"];
        assert_eq!(entries[0]["compose_acceptance"], "pinned");
        assert_eq!(entries[1]["compose_acceptance"], "key-continuity");
        assert_eq!(
            entries[1]["compose_hash"],
            hex::encode(sha(&[OTHER_COMPOSE.as_bytes()]))
        );
    }

    #[test]
    fn without_continuity_a_redeployed_model_is_still_refused_under_pinned() {
        let err = run_one(redeployed_model(Case::good([1; 32])))
            .result
            .unwrap_err();
        assert!(err.contains("not pinned"), "{err}");
    }

    /// The refusal text of an untrusted compose, captured before the
    /// refusal was typed; it must not change.
    const REDEPLOYED_MODEL_REFUSAL: &str = "model m: model_attestations[0]: model compose hash 5a4b769f4996c7d963d4242870b1b3532357e60f144d7105a71a8a183a0f9a25 is not pinned in this NEAR AI environment's policy, opencode/attestation-policy.json or opencode/attestation-policy-staging.json, nor endorsed for that role by the attestation policy feed (pass --compose-policy mr-config-only to accept it, or see scripts/refresh-attestation-policy.py)";

    #[test]
    fn a_redeployed_model_refusal_text_is_unchanged() {
        let err = run_one(redeployed_model(Case::good([1; 32])))
            .result
            .unwrap_err();
        assert_eq!(err, REDEPLOYED_MODEL_REFUSAL);
    }

    #[test]
    fn a_redeployed_model_fails_as_compose_not_trusted() {
        let mut case = redeployed_model(Case::good([1; 32]));
        case.report["model_attestations"][0]["info"]["app_name"] = "dstack-nvidia-0.5.12".into();
        let failure = launch_one(case).unwrap_err();
        let AttestationFailure::ComposeNotTrusted(nt) = &failure else {
            panic!("expected ComposeNotTrusted, got {failure:?}");
        };
        assert_eq!(nt.model, "m");
        assert_eq!(nt.role, Role::Model);
        assert_eq!(nt.hash, sha(&[OTHER_COMPOSE.as_bytes()]));
        assert_eq!(nt.app_name.as_deref(), Some("dstack-nvidia-0.5.12"));
        assert_eq!(nt.message, REDEPLOYED_MODEL_REFUSAL);
        assert_eq!(failure.message(), REDEPLOYED_MODEL_REFUSAL);

        // Without a string app_name there is none.
        let failure = launch_one(redeployed_model(Case::good([1; 32]))).unwrap_err();
        let AttestationFailure::ComposeNotTrusted(nt) = failure else {
            panic!("expected ComposeNotTrusted, got {failure:?}");
        };
        assert_eq!(nt.app_name, None);
    }

    /// The gateway's refusal carries its own prefix and role.
    #[test]
    fn a_redeployed_gateway_fails_as_compose_not_trusted() {
        let failure = launch_one(redeployed_gateway(Case::good([1; 32]))).unwrap_err();
        let AttestationFailure::ComposeNotTrusted(nt) = &failure else {
            panic!("expected ComposeNotTrusted, got {failure:?}");
        };
        assert_eq!(nt.role, Role::Gateway);
        assert_eq!(nt.hash, sha(&[OTHER_COMPOSE.as_bytes()]));
        assert!(
            nt.message.starts_with(&format!(
                "model m: gateway: gateway compose hash {} is not pinned",
                hex::encode(sha(&[OTHER_COMPOSE.as_bytes()]))
            )),
            "{}",
            nt.message
        );
    }

    #[test]
    fn a_user_trusted_redeploy_attests_and_is_reported() {
        let hash = sha(&[OTHER_COMPOSE.as_bytes()]);
        let mut case = redeployed_model(Case::good([1; 32]));
        case.policy.user_trusted.insert(hash, Role::Model);
        let a = launch_one(case).unwrap();
        assert_eq!(
            a.evidence[0]["entries"][1]["compose_acceptance"],
            "user-trusted"
        );
        assert_eq!(a.user_trusted(), vec![("m".to_string(), Role::Model, hash)]);
        // Not key continuity: that warning is for a different acceptance.
        assert!(a.key_continuity().is_empty());
        assert!(
            launch_one(Case::good([1; 32]))
                .unwrap()
                .user_trusted()
                .is_empty()
        );
    }

    /// After a yes at the prompt, the launch attests again from scratch: a
    /// second report under a fresh nonce, with the GPU verifier run on the
    /// now-trusted entry, not a reuse of the first report.
    #[test]
    fn a_yes_at_the_prompt_attests_again_in_full_under_a_fresh_nonce() {
        use crate::attest::prompt::{Ask, attest_with_consent};
        use crate::inference::NearEnvironment;

        struct Yes(usize);
        impl Ask for Yes {
            fn ask(&mut self, _text: &str) -> Option<String> {
                self.0 += 1;
                Some("y\n".into())
            }
        }

        // Both passes see the same unlisted model build; each report binds
        // its own nonce and has its own quote bytes.
        let http = FakeHttp::new();
        let mut quotes = HashMap::new();
        for n in 1u8..=2 {
            let nonce = [n; 32];
            let mut case = for_model(redeployed_model(Case::good(nonce)), "m");
            let (gw_q, m0_q) = (format!("gw-m-{n}"), format!("m0-m-{n}"));
            case.report["gateway_attestation"]["intel_quote"] = hex::encode(&gw_q).into();
            case.report["model_attestations"][0]["intel_quote"] = hex::encode(&m0_q).into();
            http.route(
                "GET",
                &report_url(BASE, "m", &nonce),
                HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: serde_json::to_vec(&case.report).unwrap(),
                },
            );
            quotes.insert(gw_q.into_bytes(), Ok(case.gw.clone()));
            quotes.insert(m0_q.into_bytes(), Ok(case.m0.clone()));
        }
        let quotes = Arc::new(FakeQuotes(quotes));
        let gpu = Arc::new(FakeGpu {
            result: Case::good([1; 32]).gpu,
            seen: Mutex::new(vec![]),
        });
        // One counter across every Attestor the closure builds.
        let nonce = counter_nonce();
        let base_policy = Case::good([1; 32]).policy;
        let home = tempfile::tempdir().unwrap();
        let mut ask = Yes(0);
        let out = attest_with_consent(
            NearEnvironment::Production,
            &AttestOptions::default(),
            (true, true),
            true,
            Some(home.path()),
            1_795_608_000,
            &mut ask,
            crate::attest::prompt::DEFAULT_FORGET_COMMAND,
            |trusted| {
                let mut policy = base_policy.clone();
                policy.user_trusted = trusted.clone();
                Attestor {
                    http: http.clone(),
                    clock: Arc::new(FixedClock(1_800_000_000)),
                    quotes: quotes.clone(),
                    snp: Arc::new(snp::KdsSnpVerifier::new(http.clone())),
                    gpus: gpu.clone(),
                    base_url: BASE.into(),
                    key: Some(DUMMY_KEY.to_string().into()),
                    models: vec!["m".into()],
                    options: AttestOptions::default(),
                    policy,
                    continuity: Continuity::default(),
                    nonce: nonce.clone(),
                }
                .attest_for_launch()
            },
        );
        assert_eq!(ask.0, 1, "one prompt");
        assert_eq!(
            http.calls(),
            vec![
                format!("GET {}", report_url(BASE, "m", &[1; 32])),
                format!("GET {}", report_url(BASE, "m", &[2; 32])),
            ],
            "a second report, under a different nonce"
        );
        // The first pass stopped at the compose check; the GPU verdict ran
        // only on the second, under its nonce.
        assert_eq!(
            *gpu.seen.lock().unwrap(),
            vec![(PAYLOAD.to_string(), hex::encode([2u8; 32]))]
        );
        let a = out.unwrap();
        let entry = &a.evidence[0]["entries"][1];
        assert_eq!(entry["compose_acceptance"], "user-trusted");
        assert_eq!(
            entry["compose_hash"],
            hex::encode(sha(&[OTHER_COMPOSE.as_bytes()]))
        );
    }

    /// Continuity vouches only for a key already attested for this model.
    #[test]
    fn continuity_does_not_vouch_for_a_new_key_or_another_models_key() {
        for c in [
            continuity("m", &[[0x44; 32]], &[]),
            continuity("other", &[KEY], &[]),
            // A gateway key is not a model key.
            continuity("x", &[], &[KEY]),
        ] {
            let mut case = redeployed_model(Case::good([1; 32]));
            case.continuity = c;
            let err = run_one(case).result.unwrap_err();
            assert!(err.contains("not pinned"), "{err}");
        }
    }

    /// Continuity replaces only the pin: every other check still applies.
    #[test]
    fn continuity_does_not_skip_any_other_check() {
        type Mutate = Box<dyn Fn(&mut Case)>;
        let cases: Vec<(&str, Mutate)> = vec![
            ("does not bind", Box::new(|c| c.m0.report_data[0] ^= 1)),
            ("nonce", Box::new(|c| c.m0.report_data[63] ^= 1)),
            ("TDX quote", Box::new(|c| c.quote_err = Some("bad".into()))),
            ("Revoked", Box::new(|c| c.m0.tcb_status = "Revoked".into())),
            (
                "GPU",
                Box::new(|c| c.gpu = Err("NRAS verdict: false".into())),
            ),
            (
                "does not match sha256(app_compose)",
                Box::new(|c| c.m0.mr_config_id = mr_config(COMPOSE)),
            ),
        ];
        for (phrase, mutate) in cases {
            let mut case = redeployed_model(Case::good([1; 32]));
            case.continuity = continuity("m", &[KEY], &[]);
            mutate(&mut case);
            let err = run_one(case).result.unwrap_err();
            assert!(err.contains(phrase), "expected {phrase:?} in {err:?}");
        }
    }

    #[test]
    fn a_redeployed_ed25519_gateway_holding_an_attested_key_is_accepted() {
        let mut case = redeployed_gateway(ed25519_gateway([1; 32]));
        case.continuity = continuity("m", &[], &[GW_KEY]);
        let a = run_one(case).result.unwrap();
        assert_eq!(a.gateway_keys, BTreeSet::from([GW_KEY]));
        assert_eq!(
            a.evidence[0]["entries"][0]["compose_acceptance"],
            "key-continuity"
        );

        // A model key does not vouch for the gateway.
        let mut case = redeployed_gateway(ed25519_gateway([1; 32]));
        case.continuity = continuity("m", &[KEY, GW_KEY], &[]);
        let err = run_one(case).result.unwrap_err();
        assert!(
            err.contains("gateway") && err.contains("not pinned"),
            "{err}"
        );
    }

    #[test]
    fn continuity_does_not_skip_any_gateway_check() {
        type Mutate = Box<dyn Fn(&mut Case)>;
        let cases: Vec<(&str, Mutate)> = vec![
            ("does not bind", Box::new(|c| c.gw.report_data[0] ^= 1)),
            ("nonce", Box::new(|c| c.gw.report_data[63] ^= 1)),
            (
                "TDX quote",
                Box::new(|c| c.gw_quote_err = Some("bad".into())),
            ),
            ("Revoked", Box::new(|c| c.gw.tcb_status = "Revoked".into())),
            (
                "does not match sha256(app_compose)",
                Box::new(|c| c.gw.mr_config_id = mr_config(COMPOSE)),
            ),
        ];
        for (phrase, mutate) in cases {
            let mut case = redeployed_gateway(ed25519_gateway([1; 32]));
            case.continuity = continuity("m", &[], &[GW_KEY]);
            mutate(&mut case);
            let err = run_one(case).result.unwrap_err();
            assert!(err.contains(phrase), "expected {phrase:?} in {err:?}");
        }
    }

    #[test]
    fn key_continuity_acceptances_are_listed_for_the_operator() {
        let mut case = redeployed_model(Case::good([1; 32]));
        case.continuity = continuity("m", &[KEY], &[]);
        let a = run_one(case).result.unwrap();
        assert_eq!(
            a.key_continuity(),
            vec![format!(
                "m model_attestations[0] compose {}",
                hex::encode(sha(&[OTHER_COMPOSE.as_bytes()]))
            )]
        );
        assert!(
            run_one(Case::good([1; 32]))
                .result
                .unwrap()
                .key_continuity()
                .is_empty()
        );
    }

    /// An ecdsa gateway attests no ed25519 key, so nothing can vouch for it.
    #[test]
    fn a_redeployed_ecdsa_gateway_is_refused_even_with_continuity() {
        let mut case = redeployed_gateway(Case::good([1; 32]));
        case.continuity = continuity("m", &[KEY], &[GW_KEY]);
        let err = run_one(case).result.unwrap_err();
        assert!(
            err.contains("gateway") && err.contains("not pinned"),
            "{err}"
        );
    }

    /// An entry the feed admits records `endorsed`, the match used and the
    /// feed version; every entry checked under a feed records its version.
    #[test]
    fn evidence_records_endorsed_with_feed_version_and_match() {
        let mut case = redeployed_model(Case::good([1; 32]));
        case.policy.endorsed.insert(
            (Match::Exact, sha(&[OTHER_COMPOSE.as_bytes()])),
            Role::Model,
        );
        case.policy.feed_version = Some(1_764_028_800);
        let a = run_one(case).result.unwrap();
        let entries = &a.evidence[0]["entries"];
        assert_eq!(entries[1]["compose_acceptance"], "endorsed");
        assert_eq!(entries[1]["compose_match"], "exact");
        assert_eq!(entries[1]["feed_version"], 1_764_028_800u64);
        assert_eq!(
            entries[1]["compose_hash"],
            hex::encode(sha(&[OTHER_COMPOSE.as_bytes()]))
        );
        assert_eq!(entries[0]["compose_acceptance"], "pinned");
        assert_eq!(entries[0]["feed_version"], 1_764_028_800u64);
        assert!(entries[0].get("compose_match").is_none(), "{entries}");
        // Endorsed is reviewed, not key continuity: the operator is not warned.
        assert!(a.key_continuity().is_empty());

        // Without a feed, neither field is recorded.
        let a = run_one(Case::good([1; 32])).result.unwrap();
        for e in a.evidence[0]["entries"].as_array().unwrap() {
            assert!(e.get("feed_version").is_none(), "{e}");
            assert!(e.get("compose_match").is_none(), "{e}");
        }
    }

    /// `Attestor::real` merges a verified feed document into the compiled-in
    /// policy, and refuses one for the other environment.
    #[test]
    fn the_real_attestor_merges_the_feed() {
        use crate::inference::NearEnvironment;
        let models = vec!["m".to_string()];
        let doc = feed::FeedDocument {
            environment: NearEnvironment::Production,
            version: 9,
            issued: 1,
            expires: 2,
            entries: vec![(Role::Model, Match::InstanceLabelV1, [0xab; 32])],
            revoked: BTreeSet::from([[0xcd; 32]]),
        };
        let a = Attestor::real(
            NearEnvironment::Production,
            None,
            &models,
            AttestOptions::default(),
            Some(&doc),
            &BTreeMap::new(),
        )
        .unwrap();
        let mut expected = load_policy(POLICY_JSON).unwrap();
        feed::merge(&mut expected, &doc);
        assert_eq!(a.policy, expected);
        assert_eq!(a.policy.feed_version, Some(9));
        let err = Attestor::real(
            NearEnvironment::Staging,
            None,
            &models,
            AttestOptions::default(),
            Some(&doc),
            &BTreeMap::new(),
        )
        .err()
        .unwrap();
        assert!(err.contains("production"), "{err}");
    }

    #[test]
    fn mr_config_only_records_its_acceptance() {
        let mut case = redeployed_model(Case::good([1; 32]));
        case.options.compose_policy = ComposePolicy::MrConfigOnly;
        let a = run_one(case).result.unwrap();
        assert_eq!(
            a.evidence[0]["entries"][1]["compose_acceptance"],
            "mr-config-only"
        );
    }

    #[test]
    fn continuity_is_seeded_from_the_sessions_attested_keys() {
        let mut a = Attested::default();
        a.keys.insert("m".into(), BTreeSet::from([KEY]));
        a.gateway_keys.insert(GW_KEY);
        a.fingerprints.insert(FP);
        assert_eq!(
            Continuity::from_attested(&a),
            continuity("m", &[KEY], &[GW_KEY])
        );
    }

    #[test]
    fn each_environment_attests_against_its_own_base_and_policy() {
        use crate::inference::NearEnvironment;
        let models = vec!["m".to_string()];
        for (near, json) in [
            (NearEnvironment::Production, POLICY_JSON),
            (NearEnvironment::Staging, POLICY_STAGING_JSON),
        ] {
            assert_eq!(policy_json(near), json);
            let a = Attestor::real(
                near,
                None,
                &models,
                AttestOptions::default(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
            assert_eq!(a.base_url, near.base_url());
            assert_eq!(a.policy, load_policy(json).unwrap());
        }
        assert_ne!(POLICY_JSON, POLICY_STAGING_JSON);
    }

    /// `Attestor::real` takes the user-trusted set into its policy, after
    /// the feed, and changes nothing else.
    #[test]
    fn the_real_attestor_takes_the_user_trusted_set() {
        use crate::inference::NearEnvironment;
        let models = vec!["m".to_string()];
        let trusted = BTreeMap::from([([0xab; 32], Role::Model), ([0xcd; 32], Role::Gateway)]);
        let doc = feed::FeedDocument {
            environment: NearEnvironment::Production,
            version: 9,
            issued: 1,
            expires: 2,
            entries: vec![(Role::Model, Match::Exact, [0xef; 32])],
            revoked: BTreeSet::new(),
        };
        let a = Attestor::real(
            NearEnvironment::Production,
            None,
            &models,
            AttestOptions::default(),
            Some(&doc),
            &trusted,
        )
        .unwrap();
        let mut expected = load_policy(POLICY_JSON).unwrap();
        feed::merge(&mut expected, &doc);
        expected.user_trusted = trusted;
        assert_eq!(a.policy, expected);
    }

    /// Every pin names the environment it was measured in, and no gateway
    /// build is pinned in both: a staging gateway is never trusted for
    /// production, nor the reverse. (Model builds may be shared.)
    #[test]
    fn no_gateway_build_is_pinned_in_both_environments() {
        let entries = |json: &str| -> Vec<(String, String)> {
            let v: Value = serde_json::from_str(json).unwrap();
            v["composeHashes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| {
                    (
                        e["sha256"].as_str().unwrap().to_string(),
                        e["source"].as_str().unwrap().to_string(),
                    )
                })
                .collect()
        };
        let pinned = |json: &str| load_policy(json).unwrap().pinned;
        for (json, name, other) in [
            (POLICY_JSON, "production", POLICY_STAGING_JSON),
            (POLICY_STAGING_JSON, "staging", POLICY_JSON),
        ] {
            let mut gateways = 0;
            for (hash, source) in entries(json) {
                assert!(
                    source.starts_with(&format!("NEAR AI {name} ")),
                    "{hash} in the {name} policy names another source: {source}"
                );
                if source.contains("gateway_attestation") {
                    gateways += 1;
                    assert!(
                        !pinned(other).contains_key(&report::hex32(&hash).unwrap()),
                        "{name} gateway {hash} is pinned in the other environment too"
                    );
                }
            }
            assert!(gateways > 0, "the {name} policy pins no gateway");
        }
    }

    #[test]
    fn the_recorded_production_evidence_is_refused_under_the_staging_policy() {
        let e = production_replay(
            PRODUCTION_RECORDED_AT,
            load_policy(POLICY_STAGING_JSON).unwrap(),
            None,
        )
        .unwrap_err();
        assert!(e.contains("not pinned"), "{e}");
    }

    /// The production compose hashes, each sha256(info.tcb_info.app_compose).
    /// 2026-10-29: the gateway (dstack-0.5.12) and the abliterated DeepSeek
    /// model entry (dstack-nvidia-0.5.11). 2026-11-20, verified by rts under
    /// mr-config-only: the redeployed gateway (dstack-0.5.12) and both
    /// model entries (dstack-nvidia-0.5.11, gpu04 and gpu02). 2026-11-23:
    /// the updated gateway and Qwen on dstack-nvidia-0.5.12 (gpu13).
    /// 2026-11-24: the redeployed gateway.
    /// 2026-12-17: the updated gateway (dstack-0.5.15) and DeepSeek-V4.1-Flash-1214-abliterated
    /// on AMD SEV-SNP Turin + NVIDIA Blackwell (deepseek-v41-1214).
    /// 2026-12-18: updated DeepSeek-V4.1-Flash-1214-abliterated compose and Kimi
    /// (moonshotai/kimi-k3.1-pro-abliterated, moonshotai/kimi-k3.1-pro).
    #[test]
    fn the_committed_policy_pins_the_production_composes() {
        let policy = load_policy(POLICY_JSON).unwrap();
        for h in [
            "f571e5dafe8f96baf116a271b4be9cba228b447dd6ebe502bbda81ede7bcc7ce",
            "ae66f844658a7aee331dcb9fb59bd40323d71d192d37719e022cc4af8389265b",
            "53cd435edbc129f848ed0ddce301f7f192446fe39683713a38537820bea7e1fb",
            "e3902667a26282dd8b4015a901848c521b20243a155a457148f88acf48a45959",
            "edabf8039210336d90fe966dfc4e48216551dfd8b05d54e96d3f3f0e0da850d4",
            "1787a4af87eaf4bb139b555c3148ea6cffb01442b9fd7db4304e23b24f4db993",
            "e4b83d924284eece9b972d8e18bd88dac4dd529031b00311ef5044eaa60ba8d9",
            "a1c3d2e1455ea32d3434722f8867398a5e85e0dbd441f81e552a81641a09c424",
            "f8d01d5b5d8ba4b1f594a7bb92a9283f339435fd1da044860febaa9dc4a95e5d",
            "d82a5c1c19936b19b77d96e650870f7b32b55c4c1571d43d05e748c313eb524c",
            "ae58532f90da82a0ca72ed0acab8bcafa5c40b5172cc853eebed542f6919f311",
            "90327caab3bd915219f9ae75ce9cba1b1bafd229298f616ffc36f048726184f2",
        ] {
            assert!(
                policy.pinned.contains_key(&report::hex32(h).unwrap()),
                "{h} is not pinned"
            );
        }
        assert_eq!(policy.pinned.len(), 12);
    }

    /// The staging compose hashes measured on 2026-11-20 and verified by rts
    /// under mr-config-only: the staging gateway (dstack-0.5.15) and the
    /// same two model entries production serves. 2026-11-23: the updated
    /// staging gateway and the same Qwen envelope as production. 2026-11-24:
    /// the redeployed staging gateway. 2026-12-17: the updated staging gateway
    /// and DeepSeek-V4.1-Flash-1214-abliterated (deepseek-v41-1214). 2026-12-18:
    /// the updated staging gateway, DeepSeek-V4.1-Flash-1214-abliterated, and Kimi.
    #[test]
    fn the_committed_staging_policy_pins_the_staging_composes() {
        let policy = load_policy(POLICY_STAGING_JSON).unwrap();
        for h in [
            "10d29b736472383a011211c5c882d85d5dd53c8d4242d9d872c64a6097bdf441",
            "e3902667a26282dd8b4015a901848c521b20243a155a457148f88acf48a45959",
            "edabf8039210336d90fe966dfc4e48216551dfd8b05d54e96d3f3f0e0da850d4",
            "85c10cc2c733cfd49e3e780384abfa53415d3f63c85a19e8350cfb08ce40c5f7",
            "e4b83d924284eece9b972d8e18bd88dac4dd529031b00311ef5044eaa60ba8d9",
            "0cf678004e2d5995cd158d4e07af7e6cd014676f9139619805ada9c727d3b688",
            "06732b258de7e442d9ed25867a9e00c50bcf55a8f07e3288b957c70debed1553",
            "d82a5c1c19936b19b77d96e650870f7b32b55c4c1571d43d05e748c313eb524c",
            "c3b15e059392d0c2eb461d673930310d706a4974a414922a8ab8569d54187c0b",
            "ae58532f90da82a0ca72ed0acab8bcafa5c40b5172cc853eebed542f6919f311",
            "90327caab3bd915219f9ae75ce9cba1b1bafd229298f616ffc36f048726184f2",
        ] {
            assert!(
                policy.pinned.contains_key(&report::hex32(h).unwrap()),
                "{h} is not pinned"
            );
        }
        assert_eq!(policy.pinned.len(), 11);
    }

    const STAGING_RECORDED_AT: u64 = 1_795_182_609;

    #[test]
    fn the_recorded_staging_evidence_attests_only_under_the_staging_policy() {
        let a = staging_replay(
            STAGING_RECORDED_AT,
            load_policy(POLICY_STAGING_JSON).unwrap(),
        )
        .unwrap();
        assert_eq!(
            a.evidence[0]["base_url"],
            crate::inference::NEAR_STAGING_BASE_URL
        );
        let entries = a.evidence[0]["entries"].as_array().unwrap();
        assert!(entries.iter().all(|e| e["tcb_status"] == "UpToDate"));
        assert!(entries.iter().all(|e| e["compose_acceptance"] == "pinned"));
        // The staging gateway's ed25519 key signs receipts.
        assert_eq!(
            a.gateway_keys,
            BTreeSet::from([report::hex32(
                "b883f3a4b5dd466b270be49609f5cda34ac5b86787d2af46742d48ec268fbfc2"
            )
            .unwrap()])
        );
        // The staging gateway is not a production build.
        let e = staging_replay(STAGING_RECORDED_AT, load_policy(POLICY_JSON).unwrap()).unwrap_err();
        assert!(e.contains("gateway") && e.contains("not pinned"), "{e}");
    }

    /// The production evidence recorded by tests/live_attest.rs on
    /// 2026-10-29 (report, PCS collateral, root CRL, NRAS answer and the
    /// JWKS key it names), replayed through the real quote and GPU
    /// verifiers at the recorded time.
    fn production_replay(
        now: u64,
        policy: Policy,
        key: Option<HostSecret>,
    ) -> Result<Attested, String> {
        replay(
            include_str!("../tests/fixtures/near-prod/live-run-2026-10-29.json"),
            now,
            policy,
            key,
        )
    }

    /// The staging evidence recorded by tests/live_attest.rs on 2026-11-20
    /// (RTS_LIVE_NEAR_ENVIRONMENT=staging), replayed the same way.
    fn staging_replay(now: u64, policy: Policy) -> Result<Attested, String> {
        replay(
            include_str!("../tests/fixtures/near-staging/live-run-2026-11-20.json"),
            now,
            policy,
            None,
        )
    }

    fn replay(
        run: &str,
        now: u64,
        policy: Policy,
        key: Option<HostSecret>,
    ) -> Result<Attested, String> {
        use base64::Engine;
        let run: Value = serde_json::from_str(run).unwrap();
        let http = FakeHttp::new();
        for e in run["exchanges"].as_array().unwrap() {
            let headers = e["headers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| {
                    (
                        h[0].as_str().unwrap().to_string(),
                        h[1].as_str().unwrap().to_string(),
                    )
                })
                .collect();
            http.route(
                e["method"].as_str().unwrap(),
                e["url"].as_str().unwrap(),
                HttpResponse {
                    status: e["status"].as_u64().unwrap() as u16,
                    headers,
                    body: base64::engine::general_purpose::STANDARD
                        .decode(e["body_b64"].as_str().unwrap())
                        .unwrap(),
                },
            );
        }
        let nonces: Vec<[u8; 32]> = run["nonces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| report::hex32(n.as_str().unwrap()).unwrap())
            .collect();
        let next_nonce = std::sync::atomic::AtomicUsize::new(0);
        let models: Vec<String> = run["models"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap().to_string())
            .collect();
        let http: Arc<dyn Http> = http;
        let clock: Arc<dyn Clock> = Arc::new(FixedClock(now));
        Attestor {
            quotes: Arc::new(PcsQuoteVerifier { http: http.clone() }),
            snp: Arc::new(snp::KdsSnpVerifier::new(http.clone())),
            gpus: Arc::new(NrasGpuVerifier {
                http: http.clone(),
                clock: clock.clone(),
            }),
            http,
            clock,
            base_url: run["base_url"].as_str().unwrap().into(),
            key,
            models,
            options: AttestOptions::default(),
            policy,
            continuity: Continuity::default(),
            nonce: Arc::new(move || {
                let idx = next_nonce.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                nonces[idx]
            }),
        }
        .attest()
    }

    const PRODUCTION_RECORDED_AT: u64 = 1_793_309_354;

    #[test]
    fn the_recorded_production_evidence_attests_under_the_default_options() {
        let a = production_replay(
            PRODUCTION_RECORDED_AT,
            load_policy(POLICY_JSON).unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(
            a.fingerprints,
            BTreeSet::from([
                report::hex32("73862c254372091cc6895b900111503860694f8916ebf0c63b18d245ba8ba5ad")
                    .unwrap(),
                report::hex32("4066aed3031802c9de0197e0e849a18133e445f2bb085b036c2a18ab47796408")
                    .unwrap(),
            ])
        );
        // The live leaf's SPKI hash is the gateway's attested fingerprint.
        use rustls::pki_types::pem::PemObject;
        let leaf = rustls::pki_types::CertificateDer::from_pem_slice(include_bytes!(
            "../tests/fixtures/near-prod/cloud-api-leaf.pem"
        ))
        .unwrap();
        assert!(
            a.fingerprints
                .contains(&crate::forwarder::pin::spki_sha256(&leaf).unwrap())
        );
        assert_eq!(
            a.keys["deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated"],
            BTreeSet::from([report::hex32(
                "88fbc43bdd80a7cc51c3f47ac7ec88b37efe2471b4e20a651281fbd81adcee78"
            )
            .unwrap()])
        );
        // Production signs receipts with the gateway's ed25519 key
        // (session d493b14cec32, 2026-10-29), so it is attested too.
        assert_eq!(
            a.gateway_keys,
            BTreeSet::from([report::hex32(
                "40599fb284f43953bb356b09080fd803c960fc10285ad90eca462ca711ad4acb"
            )
            .unwrap()])
        );
        assert_eq!(a.evidence[0]["base_url"], crate::inference::NEAR_BASE_URL);
        let entries = a.evidence[0]["entries"].as_array().unwrap();
        assert!(entries.iter().all(|e| e["tcb_status"] == "UpToDate"));
    }

    #[test]
    fn the_recorded_production_evidence_is_refused_without_its_pinned_composes() {
        let e = production_replay(PRODUCTION_RECORDED_AT, Policy::default(), None).unwrap_err();
        assert!(e.contains("not pinned"), "{e}");
    }

    #[test]
    fn the_recorded_production_evidence_is_refused_once_the_nras_token_expires() {
        let e = production_replay(
            PRODUCTION_RECORDED_AT + 7 * 24 * 3600,
            load_policy(POLICY_JSON).unwrap(),
            None,
        )
        .unwrap_err();
        assert!(e.contains("GPU attestation"), "{e}");
    }

    const PRODUCTION_1214_RECORDED_AT: u64 = 1_797_534_215;

    #[test]
    fn the_recorded_2026_12_17_sev_snp_production_evidence_attests_under_the_default_options() {
        let run = include_str!("../tests/fixtures/near-prod/live-run-2026-12-17.json");
        let a = replay(
            run,
            PRODUCTION_1214_RECORDED_AT,
            load_policy(POLICY_JSON).unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(
            a.fingerprints,
            BTreeSet::from([
                report::hex32("0b909d65b88ebe9e49f2cad9fa10151517470e2a8d627162460506f8bc0c09c8")
                    .unwrap(),
                report::hex32("4fe372c564555905b8f766fca750f245a783a4e2d979e29c74f9f76abe496fea")
                    .unwrap(),
                report::hex32("808f8a510ae9a92062e73cdab55a16dab1ceb1d19e8e2d8f8545bb2b3f041f70")
                    .unwrap(),
                report::hex32("8b4220d84c5c9f6d5349f27aa07a3e2832417274af929a6d9f765c97649102a0")
                    .unwrap(),
                report::hex32("a6dbc2dc83e0a29df37db1ad23de398a1fd52ff9fd5ba41f411ab08f761f9b7f")
                    .unwrap(),
            ])
        );
        assert_eq!(
            a.keys["deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated"],
            BTreeSet::from([report::hex32(
                "256f4805c52a9a3ff73120cd085f8efcf916bcc2d68b203c13efa72d65db6f34"
            )
            .unwrap()])
        );
        assert_eq!(
            a.gateway_keys,
            BTreeSet::from([report::hex32(
                "40599fb284f43953bb356b09080fd803c960fc10285ad90eca462ca711ad4acb"
            )
            .unwrap()])
        );
        assert_eq!(a.evidence[0]["base_url"], crate::inference::NEAR_BASE_URL);
        let entries = a.evidence[0]["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0]["tee"], "tdx");
        assert_eq!(entries[0]["tcb_status"], "UpToDate");
        assert_eq!(entries[0]["compose_acceptance"], "pinned");
        for model_entry in &entries[1..] {
            assert_eq!(model_entry["tee"], "sev-snp");
            assert_eq!(model_entry["snp_product"], "turin");
            assert_eq!(model_entry["compose_acceptance"], "pinned");
            assert_eq!(model_entry["gpu_overall"], true);
        }

        let err = replay(run, PRODUCTION_1214_RECORDED_AT, Policy::default(), None).unwrap_err();
        assert!(err.contains("not pinned"), "{err}");
    }

    const PRODUCTION_KIMI_RECORDED_AT: u64 = 1_797_645_508;

    #[test]
    fn the_recorded_2026_12_18_multi_model_sev_snp_production_evidence_attests_under_the_default_options() {
        let run = include_str!("../tests/fixtures/near-prod/live-run-2026-12-18.json");
        let a = replay(
            run,
            PRODUCTION_KIMI_RECORDED_AT,
            load_policy(POLICY_JSON).unwrap(),
            None,
        )
        .unwrap();
        let deepseek_key = report::hex32(
            "256f4805c52a9a3ff73120cd085f8efcf916bcc2d68b203c13efa72d65db6f34",
        )
        .unwrap();
        let kimi_abliterated_key = report::hex32(
            "df6859e8c533fa83cd4314969d57fc7cf69d6d6096253b829892319e8850c2a3",
        )
        .unwrap();
        let kimi_key = report::hex32(
            "3a379444d1c0da92543264cb8c7e01e4c9d0ba3edfd1b5c8e3c6ec91be2c737b",
        )
        .unwrap();
        assert_eq!(
            a.keys["deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated"],
            BTreeSet::from([deepseek_key])
        );
        assert_eq!(
            a.keys["moonshotai/kimi-k3.1-pro-abliterated"],
            BTreeSet::from([kimi_abliterated_key])
        );
        assert_eq!(
            a.keys["moonshotai/kimi-k3.1-pro"],
            BTreeSet::from([kimi_key])
        );
        assert_ne!(kimi_abliterated_key, kimi_key);
        assert_eq!(a.evidence.len(), 3);
        for ev in &a.evidence {
            let entries = ev["entries"].as_array().unwrap();
            assert_eq!(entries[0]["tee"], "tdx");
            assert_eq!(entries[0]["compose_acceptance"], "pinned");
            for model_entry in &entries[1..] {
                assert_eq!(model_entry["tee"], "sev-snp");
                assert_eq!(model_entry["snp_product"], "turin");
                assert_eq!(model_entry["compose_acceptance"], "pinned");
                assert_eq!(model_entry["gpu_overall"], true);
            }
        }
    }

    #[test]
    fn the_committed_policy_parses_and_bad_entries_are_refused() {
        load_policy(POLICY_JSON).unwrap();
        let h = "ab".repeat(32);
        let good = format!(
            r#"{{"composeHashes":[{{"sha256":"{h}","role":"model","recorded":"2026-10-28","source":"check 6"}}]}}"#
        );
        assert_eq!(
            load_policy(&good).unwrap().pinned,
            BTreeMap::from([([0xab; 32], Role::Model)])
        );
        for bad in [
            r#"{"composeHashes":[{"sha256":"zz","role":"model","recorded":"d","source":"s"}]}"#
                .to_string(),
            format!(
                r#"{{"composeHashes":[{{"sha256":"{}","role":"model","recorded":"d","source":"s"}}]}}"#,
                "ab".repeat(31)
            ),
            format!(
                r#"{{"composeHashes":[{{"sha256":"{h}","role":"model","recorded":"d","source":"s","extra":1}}]}}"#
            ),
            // One hash pinned under two roles.
            format!(
                r#"{{"composeHashes":[{{"sha256":"{h}","role":"model","recorded":"d","source":"s"}},{{"sha256":"{h}","role":"gateway","recorded":"d","source":"s"}}]}}"#
            ),
            r#"{"composeHashes":[],"other":[]}"#.to_string(),
            r#"{}"#.to_string(),
        ] {
            assert!(load_policy(&bad).is_err(), "accepted {bad}");
        }
    }

    /// Both compiled-in files load, and each entry's role agrees with the
    /// report field its `source` names.
    #[test]
    fn every_compiled_in_entry_has_a_role() {
        for json in [POLICY_JSON, POLICY_STAGING_JSON] {
            let policy = load_policy(json).unwrap();
            let v: Value = serde_json::from_str(json).unwrap();
            let entries = v["composeHashes"].as_array().unwrap();
            assert_eq!(policy.pinned.len(), entries.len());
            for e in entries {
                let source = e["source"].as_str().unwrap();
                let role = e["role"].as_str().unwrap();
                let expected = match (
                    source.contains("gateway_attestation"),
                    source.contains("model_attestations"),
                ) {
                    (true, false) => Role::Gateway,
                    (false, true) => Role::Model,
                    _ => panic!("source names no single role: {source}"),
                };
                assert_eq!(role, expected.as_str(), "{source}");
                let hash = report::hex32(e["sha256"].as_str().unwrap()).unwrap();
                assert_eq!(policy.pinned[&hash], expected, "{source}");
            }
            assert!(policy.endorsed.is_empty());
            assert!(policy.revoked.is_empty());
            assert_eq!(policy.feed_version, None);
        }
    }

    #[test]
    fn an_entry_without_a_role_is_refused() {
        let h = "ab".repeat(32);
        let json =
            format!(r#"{{"composeHashes":[{{"sha256":"{h}","recorded":"d","source":"s"}}]}}"#);
        assert!(load_policy(&json).is_err());
    }

    #[test]
    fn an_unknown_role_is_refused() {
        let h = "ab".repeat(32);
        for role in ["proxy", "Gateway", "MODEL", ""] {
            let json = format!(
                r#"{{"composeHashes":[{{"sha256":"{h}","role":"{role}","recorded":"d","source":"s"}}]}}"#
            );
            assert!(load_policy(&json).is_err(), "accepted role {role:?}");
        }
        for role in ["gateway", "model"] {
            let json = format!(
                r#"{{"composeHashes":[{{"sha256":"{h}","role":"{role}","recorded":"d","source":"s"}}]}}"#
            );
            assert!(load_policy(&json).is_ok(), "refused role {role:?}");
        }
    }

    #[test]
    fn merge_unions_fingerprints_keys_gateway_keys_and_evidence() {
        let mut a = Attested::default();
        a.fingerprints.insert(FP);
        a.gateway_keys.insert(GW_KEY);
        a.keys.entry("m".into()).or_default().insert(KEY);
        a.evidence.push(serde_json::json!(1));
        let mut b = Attested::default();
        b.fingerprints.insert([5; 32]);
        b.keys.entry("m".into()).or_default().insert([6; 32]);
        b.gateway_keys.insert([7; 32]);
        b.evidence.push(serde_json::json!(2));
        a.merge(b);
        assert_eq!(a.gateway_keys, BTreeSet::from([GW_KEY, [7; 32]]));
        assert_eq!(a.fingerprints.len(), 2);
        assert_eq!(a.keys["m"], BTreeSet::from([KEY, [6; 32]]));
        assert_eq!(a.evidence.len(), 2);
    }
}
