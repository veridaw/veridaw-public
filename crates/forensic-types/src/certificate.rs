//! Signed certificate records and static CDN revocation index types.

use crate::error::ForensicTypeError;
use crate::{
    Blake3Hex, DOMAIN_SEP_CERTIFICATE_V1, DOMAIN_SEP_REVOCATION_INDEX_V1, Ed25519PublicKeyHex,
    Ed25519SignatureHex, PerceptualAudioFingerprint, Sha256Hex, SlhDsaPublicKeyHex,
    SlhDsaSignatureHex, to_canonical_json_bytes,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Authoritative status of a `VeriDAW` certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CertificateStatus {
    Valid,
    Provisional,
    ReexaminationRequired,
    Revoked,
}

/// Certification tier granted by the private authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CertificateTier {
    Gold,
    Silver,
    Bronze,
    Rejected,
}

/// Scoring profile applied during authority arbitration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoringProfile {
    Standard,
    HardwareOrFrozen,
    StructuralComposition,
    MasterTapWitness,
}

/// 4-tier human-craft and AI-assistance designation displayed alongside certification tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CraftDesignation {
    /// 100% human composition, arrangement, mixing, and automation with zero AI assistance.
    PureHumanCraft,
    /// 100% human musical composition with technical mixing/mastering/automation assistance (`ClassB`).
    HumanWithTechAssist,
    /// Human production using co-composition / harmonic / MIDI assistance (`ClassBComp`, capped below `Gold`).
    CoAssistedComposition,
    /// Autonomous AI generation or laundering vetoed by the authority.
    AutonomousAiRejected,
}

/// Canonical unsigned payload sealed inside a `SignedCertificateRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificatePayload {
    pub schema_version: String,
    pub certificate_id: String,
    pub pcm_audio_blake3: Blake3Hex,
    pub als_project_tree_blake3: Blake3Hex,
    pub digest_canonical_blake3: Blake3Hex,
    pub issued_at_utc: i64,
    pub status: CertificateStatus,
    pub tier: CertificateTier,
    pub scoring_profile: ScoringProfile,
    pub score_total: u8,
    pub registry_version: String,
    pub extractor_version_sha256: Sha256Hex,
    pub engine_logic_sha256: Sha256Hex,
    pub has_class_b_assist_mention: bool,
    pub unclassified_plugin_count: u32,
    pub authority_key_id: String,
    /// Optional transcoding-resilient perceptual audio fingerprint sealed under `Ed25519`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perceptual_fingerprint: Option<PerceptualAudioFingerprint>,
    /// Optional 4-tier craft & assistance designation (`None` in legacy v1 certificates).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub craft_designation: Option<CraftDesignation>,
    /// Optional post-quantum key identifier bound inside the signed payload to prevent SLH-DSA downgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_authority_key_id: Option<String>,
}

impl CertificatePayload {
    /// Builds the domain-separated byte buffer signed/verified with `Ed25519`.
    pub fn signing_message_bytes(&self) -> Result<Vec<u8>, ForensicTypeError> {
        let json = to_canonical_json_bytes(self)?;
        let mut msg = Vec::with_capacity(DOMAIN_SEP_CERTIFICATE_V1.len() + json.len());
        msg.extend_from_slice(DOMAIN_SEP_CERTIFICATE_V1);
        msg.extend_from_slice(&json);
        Ok(msg)
    }
}

/// Authority-countersigned certificate record for offline and browser verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCertificateRecord {
    pub payload: CertificatePayload,
    pub authority_public_key: Ed25519PublicKeyHex,
    pub ed25519_signature: Ed25519SignatureHex,
    /// Optional hybrid post-quantum signature algorithm identifier (`SLH-DSA-SHA2-128s`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_algorithm: Option<String>,
    /// Optional pinned `SLH-DSA-SHA2-128s` public key (`64` lowercase hex chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_authority_public_key: Option<SlhDsaPublicKeyHex>,
    /// Optional `SLH-DSA-SHA2-128s` signature countersigning `payload.signing_message_bytes()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<SlhDsaSignatureHex>,
}

impl SignedCertificateRecord {
    /// Returns `true` if any hybrid post-quantum signature metadata field is present.
    #[must_use]
    pub fn has_any_pq_field(&self) -> bool {
        self.pq_algorithm.is_some()
            || self.pq_authority_public_key.is_some()
            || self.pq_signature.is_some()
    }

    /// Returns `true` only when all three hybrid post-quantum fields are present.
    #[must_use]
    pub fn has_complete_pq_signature(&self) -> bool {
        self.pq_algorithm.is_some()
            && self.pq_authority_public_key.is_some()
            && self.pq_signature.is_some()
    }
}

/// Per-master status entry inside the static CDN revocation index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationIndexEntry {
    pub certificate_id: String,
    pub status: CertificateStatus,
    pub tier: CertificateTier,
    pub score_total: u8,
    pub updated_at_utc: i64,
    pub engine_logic_sha256: Sha256Hex,
    pub registry_version: String,
    pub status_reason_code: String,
    /// Optional 4-tier craft & assistance designation (`None` in legacy v1 index entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub craft_designation: Option<CraftDesignation>,
}

/// Unsigned static revocation index payload indexed by invariant `pcm_audio_blake3`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticRevocationIndexPayload {
    pub schema_version: String,
    pub index_sequence: u64,
    pub published_at_utc: i64,
    pub authority_key_id: String,
    /// Map keyed by canonical `pcm_audio_blake3` for `O(log n)` lookup invariant across lossless transcodes.
    pub entries_by_pcm_blake3: BTreeMap<Blake3Hex, RevocationIndexEntry>,
    /// Optional post-quantum key identifier bound inside the signed payload to prevent SLH-DSA downgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_authority_key_id: Option<String>,
}

impl StaticRevocationIndexPayload {
    /// Builds the domain-separated byte buffer signed/verified with `Ed25519`.
    pub fn signing_message_bytes(&self) -> Result<Vec<u8>, ForensicTypeError> {
        let json = to_canonical_json_bytes(self)?;
        let mut msg = Vec::with_capacity(DOMAIN_SEP_REVOCATION_INDEX_V1.len() + json.len());
        msg.extend_from_slice(DOMAIN_SEP_REVOCATION_INDEX_V1);
        msg.extend_from_slice(&json);
        Ok(msg)
    }
}

/// Signed static index deployed to Cloudflare Pages (`status_index.signed.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticRevocationIndex {
    pub payload: StaticRevocationIndexPayload,
    pub authority_public_key: Ed25519PublicKeyHex,
    pub ed25519_signature: Ed25519SignatureHex,
    /// Optional hybrid post-quantum signature algorithm identifier (`SLH-DSA-SHA2-128s`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_algorithm: Option<String>,
    /// Optional pinned `SLH-DSA-SHA2-128s` public key (`64` lowercase hex chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_authority_public_key: Option<SlhDsaPublicKeyHex>,
    /// Optional `SLH-DSA-SHA2-128s` signature countersigning `payload.signing_message_bytes()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<SlhDsaSignatureHex>,
}

impl StaticRevocationIndex {
    /// Returns `true` if any hybrid post-quantum signature metadata field is present.
    #[must_use]
    pub fn has_any_pq_field(&self) -> bool {
        self.pq_algorithm.is_some()
            || self.pq_authority_public_key.is_some()
            || self.pq_signature.is_some()
    }

    /// Returns `true` only when all three hybrid post-quantum fields are present.
    #[must_use]
    pub fn has_complete_pq_signature(&self) -> bool {
        self.pq_algorithm.is_some()
            && self.pq_authority_public_key.is_some()
            && self.pq_signature.is_some()
    }
}
