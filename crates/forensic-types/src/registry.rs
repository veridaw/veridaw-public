//! Obfuscated salted plugin registry types (Strate B — protected outside GNU `AGPLv3`).

use crate::error::ForensicTypeError;
use crate::{
    Blake3Hex, DOMAIN_SEP_REGISTRY_V1, Ed25519PublicKeyHex, Ed25519SignatureHex,
    SlhDsaPublicKeyHex, SlhDsaSignatureHex, to_canonical_json_bytes,
};
use serde::{Deserialize, Serialize};

/// Classification tier of an audio plugin or device in the salted registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PluginClass {
    /// Deterministic synthesis or legitimate DSP processing.
    ClassA,
    /// Technical mixing, mastering, or automation assistance utility permitted with mention (`GOLD` eligible).
    ClassB,
    /// Co-composition / harmonic or MIDI idea assistance utility (`SILVER`/`BRONZE` cap, explicit mention).
    ClassBComp,
    /// Autonomous AI music/vocal generator triggering an immediate hard veto.
    ClassC,
}

/// Single salted entry stored in `plugins_registry` (never holds plaintext names or raw UIDs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaltedRegistryEntry {
    /// Digest `BLAKE3(registry_salt_bytes || canonical_uid.as_bytes())`.
    pub salted_uid_blake3: Blake3Hex,
    pub class: PluginClass,
}

/// Canonical unsigned payload of the obfuscated plugin registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginsRegistryPayload {
    pub schema_version: String,
    pub registry_version: String,
    pub published_at_utc: i64,
    /// Public versioned 32-byte cryptographic salt encoded as 64 lowercase hex characters.
    pub salt_hex: String,
    pub authority_key_id: String,
    /// Entries sorted ascending by `salted_uid_blake3` for deterministic serialization & binary search.
    pub entries: Vec<SaltedRegistryEntry>,
    /// Optional post-quantum key identifier bound inside the signed payload to prevent SLH-DSA downgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_authority_key_id: Option<String>,
}

impl PluginsRegistryPayload {
    /// Decodes the 32-byte registry salt from `salt_hex` (strictly 64 lowercase hex chars).
    pub fn salt_bytes(&self) -> Result<[u8; 32], ForensicTypeError> {
        if self.salt_hex.len() != 64
            || !self
                .salt_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ForensicTypeError::InvalidSaltLength);
        }
        let decoded =
            hex::decode(&self.salt_hex).map_err(|_| ForensicTypeError::InvalidSaltLength)?;
        decoded
            .try_into()
            .map_err(|_| ForensicTypeError::InvalidSaltLength)
    }

    /// Builds the domain-separated byte buffer signed/verified with `Ed25519`.
    pub fn signing_message_bytes(&self) -> Result<Vec<u8>, ForensicTypeError> {
        let json = to_canonical_json_bytes(self)?;
        let mut msg = Vec::with_capacity(DOMAIN_SEP_REGISTRY_V1.len() + json.len());
        msg.extend_from_slice(DOMAIN_SEP_REGISTRY_V1);
        msg.extend_from_slice(&json);
        Ok(msg)
    }

    /// Looks up a normalized `canonical_uid` offline using salted `BLAKE3`.
    pub fn lookup_canonical_uid(
        &self,
        canonical_uid: &str,
    ) -> Result<Option<PluginClass>, ForensicTypeError> {
        let salt = self.salt_bytes()?;
        let target = compute_salted_plugin_hash(&salt, canonical_uid);

        if self
            .entries
            .windows(2)
            .all(|w| w[0].salted_uid_blake3 <= w[1].salted_uid_blake3)
        {
            return Ok(self
                .entries
                .binary_search_by(|entry| entry.salted_uid_blake3.cmp(&target))
                .ok()
                .map(|idx| self.entries[idx].class));
        }

        Ok(self
            .entries
            .iter()
            .find(|entry| entry.salted_uid_blake3 == target)
            .map(|entry| entry.class))
    }
}

/// Cryptographically signed plugin registry (`plugins_registry.json` / `.bin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPluginsRegistry {
    pub payload: PluginsRegistryPayload,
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

impl SignedPluginsRegistry {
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

/// Computes the canonical salted plugin fingerprint `BLAKE3(salt_bytes || canonical_uid)`.
#[must_use]
pub fn compute_salted_plugin_hash(salt_bytes: &[u8; 32], canonical_uid: &str) -> Blake3Hex {
    let mut hasher = blake3::Hasher::new();
    hasher.update(salt_bytes);
    hasher.update(canonical_uid.as_bytes());
    Blake3Hex::from_bytes(*hasher.finalize().as_bytes())
}
