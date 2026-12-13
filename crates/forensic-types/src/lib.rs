//! Immutable, host-agnostic zero-knowledge forensic data contract for `VeriDAW`.
//!
//! Compiles natively and for `wasm32-unknown-unknown` with zero file or network I/O.

#![forbid(unsafe_code)]

pub mod certificate;
pub mod digest;
pub mod error;
pub mod registry;
pub mod session;
pub mod spectral;
pub mod tap;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub use certificate::{
    CertificatePayload, CertificateStatus, CertificateTier, CraftDesignation, RevocationIndexEntry,
    ScoringProfile, SignedCertificateRecord, StaticRevocationIndex, StaticRevocationIndexPayload,
};
pub use digest::{
    BandCorrelations, ForensicDigest, LongSampleSpectralEntry, PcmFormatSummary,
    PerceptualAudioFingerprint, PluginClassificationSummary, StemSplitForensics,
    StructuralIndicators,
};
pub use error::ForensicTypeError;
pub use registry::{
    PluginClass, PluginsRegistryPayload, SaltedRegistryEntry, SignedPluginsRegistry,
    compute_salted_plugin_hash,
};
pub use session::{
    ActivePluginSignature, AnonymizedTrackSummary, BackupDeltaSnapshot, BwfBextSummary,
    ClipTimeSpan, HostDawKind, HostVersionInfo, LocalMidiActivityEvent, MidiBiometricsAggregate,
    NormalizedSession, PluginFormat, SampleCategory, SampleProvenanceRecord, TempoAutomationMap,
    TempoPoint, TopologyAnomaly, TopologyAnomalyKind, TopologyIntegrityReport, TrackKind,
    WarpMarkerPoint,
};
pub use spectral::LatentSpectralTelemetry;
pub use tap::{
    MAX_TAP_ENVELOPE_BINS, MAX_TAP_WITNESS_JSON_BYTES, MasterTapWitness, TAP_WITNESS_SCHEMA_VERSION,
};

/// Canonical C2PA assertion label reserved for official `VeriDAW` audits.
pub const C2PA_AUDIT_ASSERTION_LABEL: &str = "org.veridaw.audit";

/// Current canonical schema version of the `forensic-types` contract.
pub const FORENSIC_SCHEMA_VERSION: &str = "1.0.0";

/// Exact number of `f32` scalar descriptors inside `LatentSpectralTelemetry`.
pub const LATENT_SPECTRAL_SCALAR_COUNT: usize = 32;

/// Strict serialized JSON size limit (bytes) for `LatentSpectralTelemetry`.
pub const MAX_LATENT_SPECTRAL_JSON_BYTES: usize = 2048;

/// Domain separation prefix for `SignedPluginsRegistry` signatures.
pub const DOMAIN_SEP_REGISTRY_V1: &[u8] = b"VERIDAW-REGISTRY-V1\0";
/// Domain separation prefix for `SignedCertificateRecord` signatures.
pub const DOMAIN_SEP_CERTIFICATE_V1: &[u8] = b"VERIDAW-CERTIFICATE-V1\0";
/// Domain separation prefix for `StaticRevocationIndex` signatures.
pub const DOMAIN_SEP_REVOCATION_INDEX_V1: &[u8] = b"VERIDAW-REVOCATION-INDEX-V1\0";
/// Domain separation prefix for invariant `pcm_audio_blake3` hashing.
pub const DOMAIN_SEP_PCM_CANONICAL_V1: &[u8] = b"VERIDAW-PCM-V1\0";

/// Post-quantum stateless hash-based signature algorithm identifier (`NIST FIPS 205`).
pub const PQ_ALGORITHM_SLH_DSA_SHA2_128S: &str = "SLH-DSA-SHA2-128s";
/// Context string binding `SLH-DSA-SHA2-128s` signatures on `SignedCertificateRecord`.
pub const PQ_CTX_CERTIFICATE_V1: &[u8] = b"VERIDAW-PQ-CERT-V1";
/// Context string binding `SLH-DSA-SHA2-128s` signatures on `StaticRevocationIndex`.
pub const PQ_CTX_REVOCATION_INDEX_V1: &[u8] = b"VERIDAW-PQ-INDEX-V1";
/// Context string binding `SLH-DSA-SHA2-128s` signatures on `SignedPluginsRegistry`.
pub const PQ_CTX_REGISTRY_V1: &[u8] = b"VERIDAW-PQ-REG-V1";

fn validate_lowercase_hex(
    raw: &str,
    expected_len: usize,
    kind: &'static str,
) -> Result<(), ForensicTypeError> {
    if raw.len() != expected_len {
        return Err(ForensicTypeError::InvalidHexLength {
            kind,
            expected: expected_len,
            actual: raw.len(),
        });
    }
    if !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ForensicTypeError::InvalidHexEncoding { kind });
    }
    Ok(())
}

fn decode_fixed_hex<const N: usize>(raw: &str) -> [u8; N] {
    let mut out = [0u8; N];
    // Validated invariant on construction guarantees exact length and lowercase hex digits.
    if let Ok(bytes) = hex::decode(raw)
        && bytes.len() == N
    {
        out.copy_from_slice(&bytes);
    }
    out
}

/// Canonical lowercase hex-encoded 32-byte `BLAKE3` digest (`64` hex chars).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Blake3Hex(String);

impl Blake3Hex {
    /// Wraps a 32-byte `BLAKE3` digest as lowercase canonical hex.
    #[must_use]
    pub fn from_bytes(digest: [u8; 32]) -> Self {
        Self(hex::encode(digest))
    }

    /// Parses and strictly validates a 64-character lowercase hex string.
    pub fn parse(hex_str: impl Into<String>) -> Result<Self, ForensicTypeError> {
        let s = hex_str.into();
        validate_lowercase_hex(&s, 64, "Blake3Hex")?;
        Ok(Self(s))
    }

    /// Returns the canonical 64-character lowercase hex slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Decodes back into raw 32 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        decode_fixed_hex(&self.0)
    }
}

impl<'de> Deserialize<'de> for Blake3Hex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Canonical lowercase hex-encoded 32-byte `SHA-256` digest (`64` hex chars).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Sha256Hex(String);

impl Sha256Hex {
    /// Wraps a 32-byte `SHA-256` digest as lowercase canonical hex.
    #[must_use]
    pub fn from_bytes(digest: [u8; 32]) -> Self {
        Self(hex::encode(digest))
    }

    /// Parses and strictly validates a 64-character lowercase hex string.
    pub fn parse(hex_str: impl Into<String>) -> Result<Self, ForensicTypeError> {
        let s = hex_str.into();
        validate_lowercase_hex(&s, 64, "Sha256Hex")?;
        Ok(Self(s))
    }

    /// Returns the canonical 64-character lowercase hex slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for Sha256Hex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Canonical lowercase hex-encoded 64-byte `Ed25519` signature (`128` hex chars).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Ed25519SignatureHex(String);

impl Ed25519SignatureHex {
    /// Wraps a 64-byte `Ed25519` signature as lowercase canonical hex.
    #[must_use]
    pub fn from_bytes(sig: [u8; 64]) -> Self {
        Self(hex::encode(sig))
    }

    /// Parses and strictly validates a 128-character lowercase hex string.
    pub fn parse(hex_str: impl Into<String>) -> Result<Self, ForensicTypeError> {
        let s = hex_str.into();
        validate_lowercase_hex(&s, 128, "Ed25519SignatureHex")?;
        Ok(Self(s))
    }

    /// Returns the canonical 128-character lowercase hex slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Decodes back into raw 64 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 64] {
        decode_fixed_hex(&self.0)
    }
}

impl<'de> Deserialize<'de> for Ed25519SignatureHex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Canonical lowercase hex-encoded 32-byte `Ed25519` public key (`64` hex chars).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Ed25519PublicKeyHex(String);

impl Ed25519PublicKeyHex {
    /// Wraps a 32-byte `Ed25519` public key as lowercase canonical hex.
    #[must_use]
    pub fn from_bytes(pk: [u8; 32]) -> Self {
        Self(hex::encode(pk))
    }

    /// Parses and strictly validates a 64-character lowercase hex string.
    pub fn parse(hex_str: impl Into<String>) -> Result<Self, ForensicTypeError> {
        let s = hex_str.into();
        validate_lowercase_hex(&s, 64, "Ed25519PublicKeyHex")?;
        Ok(Self(s))
    }

    /// Returns the canonical 64-character lowercase hex slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Decodes back into raw 32 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        decode_fixed_hex(&self.0)
    }
}

impl<'de> Deserialize<'de> for Ed25519PublicKeyHex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Canonical lowercase hex-encoded 32-byte `SLH-DSA-SHA2-128s` public key (`64` hex chars, NIST FIPS 205).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SlhDsaPublicKeyHex(String);

impl SlhDsaPublicKeyHex {
    /// Wraps a 32-byte `SLH-DSA-SHA2-128s` public key as lowercase canonical hex.
    #[must_use]
    pub fn from_bytes(pk: [u8; 32]) -> Self {
        Self(hex::encode(pk))
    }

    /// Parses and strictly validates a 64-character lowercase hex string.
    pub fn parse(hex_str: impl Into<String>) -> Result<Self, ForensicTypeError> {
        let s = hex_str.into();
        validate_lowercase_hex(&s, 64, "SlhDsaPublicKeyHex")?;
        Ok(Self(s))
    }

    /// Returns the canonical 64-character lowercase hex slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Decodes back into raw 32 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        decode_fixed_hex(&self.0)
    }
}

impl<'de> Deserialize<'de> for SlhDsaPublicKeyHex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Canonical lowercase hex-encoded 7,856-byte `SLH-DSA-SHA2-128s` signature (`15,712` hex chars, NIST FIPS 205).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SlhDsaSignatureHex(String);

impl SlhDsaSignatureHex {
    /// Wraps a 7,856-byte `SLH-DSA-SHA2-128s` signature as lowercase canonical hex.
    #[must_use]
    pub fn from_bytes(sig: &[u8; 7856]) -> Self {
        Self(hex::encode(sig))
    }

    /// Parses and strictly validates a 15,712-character lowercase hex string.
    pub fn parse(hex_str: impl Into<String>) -> Result<Self, ForensicTypeError> {
        let s = hex_str.into();
        validate_lowercase_hex(&s, 15_712, "SlhDsaSignatureHex")?;
        Ok(Self(s))
    }

    /// Returns the canonical 15,712-character lowercase hex slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Decodes back into raw 7,856 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 7856] {
        decode_fixed_hex(&self.0)
    }
}

impl<'de> Deserialize<'de> for SlhDsaSignatureHex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

fn canonicalize_value(val: Value) -> Value {
    match val {
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize_value).collect()),
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_value(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// Serializes any `Serialize` value into a deterministic compact JSON string
/// with recursively sorted object keys.
pub fn to_canonical_json_string<T: Serialize>(value: &T) -> Result<String, ForensicTypeError> {
    let raw_value = serde_json::to_value(value)?;
    let canonical = canonicalize_value(raw_value);
    Ok(serde_json::to_string(&canonical)?)
}

/// Serializes any `Serialize` value into deterministic compact UTF-8 JSON bytes
/// with recursively sorted object keys.
pub fn to_canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ForensicTypeError> {
    Ok(to_canonical_json_string(value)?.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_telemetry() -> LatentSpectralTelemetry {
        LatentSpectralTelemetry {
            slope_db_per_khz_14k: -1.25,
            slope_db_per_khz_16k: -2.10,
            slope_db_per_khz_18k: -3.45,
            slope_db_per_khz_20k: -4.80,
            slope_db_per_khz_22k: -6.15,
            flatness_mean_bands: [0.12, 0.21, 0.31, 0.41, 0.51, 0.61],
            flatness_var_bands: [0.01, 0.02, 0.03, 0.04, 0.05, 0.06],
            phase_coherence_q25: 0.35,
            phase_coherence_q50: 0.62,
            phase_coherence_q75: 0.89,
            noise_floor_shannon_entropy: 4.12,
            noise_floor_kurtosis: 3.04,
            noise_floor_energy_ratio_low: 0.58,
            noise_floor_energy_ratio_high: 0.42,
            micro_hole_density_low_mid: 0.02,
            micro_hole_density_high_mid: 0.03,
            micro_hole_density_air: 0.04,
            micro_hole_mean_depth_db: -4.5,
            max_drop_db_500hz_around_16k: 3.1,
            max_drop_db_500hz_around_22k05: 5.4,
            hf_to_mid_energy_ratio_db: -14.2,
            transient_spectral_flux_skewness: 0.77,
        }
    }

    fn sample_structural_indicators() -> StructuralIndicators {
        StructuralIndicators {
            topology_valid: true,
            topology_anomaly_count: 0,
            next_pointee_id: 4096,
            backup_snapshot_count: 4,
            backup_distinct_timestamps_count: 4,
            backup_non_monotonic_steps: 2,
            backup_span_seconds: 7200,
            active_midi_tracks: 3,
            active_audio_tracks: 2,
            active_return_tracks: 1,
            active_group_tracks: 1,
            total_automation_envelopes: 14,
            total_automation_points: 220,
            midi_biometrics: MidiBiometricsAggregate {
                total_enabled_notes: 480,
                disabled_notes_count: 12,
                out_of_loop_residual_notes_count: 8,
                mpe_expression_events_count: 32,
                velocity_mean: 88.4,
                velocity_std_dev: 14.2,
                off_velocity_mean: 64.0,
                off_velocity_std_dev: 9.1,
                velocity_deviation_mean: 4.5,
                velocity_deviation_nonzero_ratio: 0.42,
                unique_velocity_levels: 41,
                micro_timing_std_beats: 0.015,
                micro_timing_lag1_autocorr: 0.42,
                grid_snapped_note_ratio: 0.05,
            },
            recorded_energy_ratio: 0.25,
            freeze_energy_ratio: 0.10,
            imported_energy_ratio: 0.05,
            valid_bwf_recorded_count: 1,
            take_lanes_total_count: 2,
            long_samples_over_8s_count: 1,
            preexisting_c2pa_generative_detected: false,
            backup_min_pointee_continuity: Some(0.85),
            stem_split_forensics: Some(StemSplitForensics {
                stem_count_evaluated: 2,
                linear_sum_residual_db: -8.5,
                mean_cross_stem_bleed: 0.12,
                stem_split_suspicion_score: 0.05,
            }),
            backup_max_single_step_note_surge_ratio: Some(0.28),
            exported_stems_count: 0,
            midi_onset_correlation: None,
            tap_witness_present: false,
            tap_playhead_continuity_ratio: None,
            tap_witness_blake3: None,
        }
    }

    fn sample_digest() -> ForensicDigest {
        let b3 = Blake3Hex::from_bytes([0xab; 32]);
        let s256 = Sha256Hex::from_bytes([0xcd; 32]);
        ForensicDigest {
            schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
            assertion_label: C2PA_AUDIT_ASSERTION_LABEL.to_owned(),
            audit_timestamp_utc: 1_795_500_000,
            pcm_audio_blake3: b3.clone(),
            pcm_format: PcmFormatSummary {
                sample_rate_hz: 48_000,
                channels: 2,
                total_frames: 4_800_000,
                duration_seconds: 100.0,
            },
            als_project_tree_blake3: Blake3Hex::from_bytes([0x12; 32]),
            extractor_version: "0.1.0".to_owned(),
            extractor_version_sha256: s256,
            registry_version: "2026.11.01".to_owned(),
            registry_salt_hex: hex::encode([0x55u8; 32]),
            host_daw: HostDawKind::AbletonLive,
            host_version_major: 12,
            host_version_minor: 1,
            plugin_classification: PluginClassificationSummary {
                class_a_count: 5,
                class_b_count: 1,
                class_c_count: 0,
                class_b_salted_hashes: vec![b3.clone()],
                class_b_comp_count: 0,
                class_b_comp_salted_hashes: vec![],
                historical_class_b_count: 0,
                historical_class_b_comp_count: 0,
                historical_class_c_count: 0,
                class_b_comp_track_ratio_bp: 0,
            },
            unclassified_plugin_uids: vec![],
            r_global_correlation: 0.94,
            band_correlations: BandCorrelations {
                band1_low_20_150hz: 0.95,
                band2_mid_150_4000hz: 0.96,
                band3_high_4000_16000hz: 0.89,
                optimal_lag_seconds: 0.25,
            },
            structural_indicators: sample_structural_indicators(),
            master_spectral_telemetry: sample_telemetry(),
            long_sample_telemetries: vec![LongSampleSpectralEntry {
                sample_id_blake3: b3,
                category: SampleCategory::Recorded,
                duration_seconds: 12.5,
                preexisting_c2pa_generative: false,
                telemetry: sample_telemetry(),
            }],
            perceptual_fingerprint: Some(PerceptualAudioFingerprint {
                algorithm: "veridaw-subband-energy-diff-v1".to_owned(),
                hop_seconds_x1000: 500,
                frame_count: 4,
                bit_blocks_hex: "deadbeef01020304aabbccdd11223344".to_owned(),
            }),
            log_rms_r_global: None,
            log_rms_band_correlations: None,
            tap_r_global: None,
            tap_band_correlations: None,
        }
    }

    #[test]
    fn canonical_json_is_deterministic_and_sorted() {
        #[derive(Serialize)]
        struct Unordered {
            z: u8,
            a: Inner,
        }
        #[derive(Serialize)]
        struct Inner {
            d: u8,
            b: u8,
        }

        let val = Unordered {
            z: 9,
            a: Inner { d: 4, b: 2 },
        };
        let s1 = to_canonical_json_string(&val).expect("canonical serialize");
        let s2 = to_canonical_json_string(&val).expect("canonical serialize again");
        assert_eq!(s1, r#"{"a":{"b":2,"d":4},"z":9}"#);
        assert_eq!(s1, s2);
    }

    #[test]
    fn hex_newtypes_reject_invalid_length_uppercase_and_non_hex() {
        assert!(Blake3Hex::parse("abcd").is_err());
        assert!(Blake3Hex::parse("AB".repeat(32)).is_err());
        assert!(Blake3Hex::parse("zz".repeat(32)).is_err());
        assert!(Sha256Hex::parse("00".repeat(31)).is_err());
        assert!(Ed25519PublicKeyHex::parse("AA".repeat(32)).is_err());
        assert!(Ed25519SignatureHex::parse("ff".repeat(63)).is_err());

        // Strict validation must also reject malformed values during serde deserialization.
        let bad_json = format!("\"{}\"", "AB".repeat(32));
        assert!(serde_json::from_str::<Blake3Hex>(&bad_json).is_err());

        let valid_b3 = Blake3Hex::from_bytes([0x0f; 32]);
        assert_eq!(valid_b3.to_bytes(), [0x0f; 32]);
    }

    #[test]
    fn spectral_telemetry_has_32_scalars_and_stays_under_2kib() {
        let mut telemetry = sample_telemetry();
        assert_eq!(telemetry.to_scalar_array().len(), 32);
        telemetry.validate().expect("valid telemetry");

        let json_bytes = to_canonical_json_bytes(&telemetry).expect("serialize telemetry");
        assert!(
            json_bytes.len() < MAX_LATENT_SPECTRAL_JSON_BYTES,
            "telemetry serialized to {} bytes",
            json_bytes.len()
        );

        telemetry.slope_db_per_khz_16k = f32::NAN;
        assert!(telemetry.validate().is_err());

        telemetry.slope_db_per_khz_16k = f32::INFINITY;
        assert!(telemetry.validate().is_err());
    }

    #[test]
    fn forensic_digest_validates_and_roundtrips_compactly() {
        assert_eq!(C2PA_AUDIT_ASSERTION_LABEL, "org.veridaw.audit");
        let digest = sample_digest();
        digest.validate().expect("digest valid");
        let canonical_json = to_canonical_json_string(&digest).expect("serialize digest");
        assert!(canonical_json.len() < 16_384);

        let decoded: ForensicDigest =
            serde_json::from_str(&canonical_json).expect("deserialize digest");
        assert_eq!(digest, decoded);

        let h1 = digest.canonical_digest_blake3().expect("hash 1");
        let h2 = decoded.canonical_digest_blake3().expect("hash 2");
        assert_eq!(h1, h2);

        let mut bad_digest = digest;
        bad_digest.assertion_label = "org.other.unofficial".to_owned();
        assert!(bad_digest.validate().is_err());

        bad_digest.assertion_label = C2PA_AUDIT_ASSERTION_LABEL.to_owned();
        bad_digest.r_global_correlation = f64::NAN;
        assert!(bad_digest.validate().is_err());
    }

    #[test]
    fn certificate_status_and_records_roundtrip() {
        assert_eq!(
            serde_json::to_string(&CertificateStatus::Valid).unwrap(),
            "\"VALID\""
        );
        assert_eq!(
            serde_json::to_string(&CertificateStatus::Provisional).unwrap(),
            "\"PROVISIONAL\""
        );
        assert_eq!(
            serde_json::to_string(&CertificateStatus::ReexaminationRequired).unwrap(),
            "\"REEXAMINATION_REQUIRED\""
        );
        assert_eq!(
            serde_json::to_string(&CertificateStatus::Revoked).unwrap(),
            "\"REVOKED\""
        );

        let pcm_hash = Blake3Hex::from_bytes([0x11; 32]);
        let mut entries = BTreeMap::new();
        entries.insert(
            pcm_hash.clone(),
            RevocationIndexEntry {
                certificate_id: "vdaw-0001".to_owned(),
                status: CertificateStatus::Valid,
                tier: CertificateTier::Silver,
                score_total: 92,
                updated_at_utc: 1_795_500_100,
                engine_logic_sha256: Sha256Hex::from_bytes([0x22; 32]),
                registry_version: "2026.11.01".to_owned(),
                status_reason_code: "OK".to_owned(),
                craft_designation: Some(CraftDesignation::PureHumanCraft),
            },
        );
        let index = StaticRevocationIndex {
            payload: StaticRevocationIndexPayload {
                schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
                index_sequence: 1,
                published_at_utc: 1_795_500_200,
                authority_key_id: "root-2026".to_owned(),
                entries_by_pcm_blake3: entries,
                pq_authority_key_id: None,
            },
            authority_public_key: Ed25519PublicKeyHex::from_bytes([0x33; 32]),
            ed25519_signature: Ed25519SignatureHex::from_bytes([0x44; 64]),
            pq_algorithm: None,
            pq_authority_public_key: None,
            pq_signature: None,
        };
        let encoded = to_canonical_json_string(&index).expect("serialize index");
        let decoded: StaticRevocationIndex =
            serde_json::from_str(&encoded).expect("deserialize index");
        assert_eq!(index, decoded);
        assert!(
            index
                .payload
                .signing_message_bytes()
                .expect("signing msg")
                .starts_with(DOMAIN_SEP_REVOCATION_INDEX_V1)
        );
    }

    #[test]
    fn salted_plugin_registry_lookup_works_deterministically() {
        let salt = [0x7au8; 32];
        let uid_a = "ableton-native:Operator";
        let uid_b = "vst2:5365726d";
        let uid_c = "vst3:00112233-44556677-8899aabb-ccddeeff";

        let h_a = compute_salted_plugin_hash(&salt, uid_a);
        let h_b = compute_salted_plugin_hash(&salt, uid_b);
        let h_c = compute_salted_plugin_hash(&salt, uid_c);
        assert_ne!(h_a, h_b);
        assert_ne!(h_b, h_c);
        assert_eq!(h_a, compute_salted_plugin_hash(&salt, uid_a));

        let mut entries = vec![
            SaltedRegistryEntry {
                salted_uid_blake3: h_a,
                class: PluginClass::ClassA,
            },
            SaltedRegistryEntry {
                salted_uid_blake3: h_b,
                class: PluginClass::ClassB,
            },
            SaltedRegistryEntry {
                salted_uid_blake3: h_c,
                class: PluginClass::ClassC,
            },
        ];
        entries.sort_by(|x, y| x.salted_uid_blake3.cmp(&y.salted_uid_blake3));

        let payload = PluginsRegistryPayload {
            schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
            registry_version: "2026.11.01".to_owned(),
            published_at_utc: 1_795_500_000,
            salt_hex: hex::encode(salt),
            authority_key_id: "root-2026".to_owned(),
            entries,
            pq_authority_key_id: None,
        };
        assert_eq!(
            payload.lookup_canonical_uid(uid_a).unwrap(),
            Some(PluginClass::ClassA)
        );
        assert_eq!(
            payload.lookup_canonical_uid(uid_b).unwrap(),
            Some(PluginClass::ClassB)
        );
        assert_eq!(
            payload.lookup_canonical_uid(uid_c).unwrap(),
            Some(PluginClass::ClassC)
        );
        assert_eq!(payload.lookup_canonical_uid("vst2:ffffffff").unwrap(), None);

        let record = SignedCertificateRecord {
            payload: CertificatePayload {
                schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
                certificate_id: "vdaw-0001".to_owned(),
                pcm_audio_blake3: Blake3Hex::from_bytes([0x01; 32]),
                als_project_tree_blake3: Blake3Hex::from_bytes([0x02; 32]),
                digest_canonical_blake3: Blake3Hex::from_bytes([0x03; 32]),
                issued_at_utc: 1_795_500_050,
                status: CertificateStatus::Provisional,
                tier: CertificateTier::Silver,
                scoring_profile: ScoringProfile::Standard,
                score_total: 88,
                registry_version: "2026.11.01".to_owned(),
                extractor_version_sha256: Sha256Hex::from_bytes([0x04; 32]),
                engine_logic_sha256: Sha256Hex::from_bytes([0x05; 32]),
                has_class_b_assist_mention: true,
                unclassified_plugin_count: 1,
                authority_key_id: "root-2026".to_owned(),
                perceptual_fingerprint: None,
                craft_designation: Some(CraftDesignation::HumanWithTechAssist),
                pq_authority_key_id: None,
            },
            authority_public_key: Ed25519PublicKeyHex::from_bytes([0x06; 32]),
            ed25519_signature: Ed25519SignatureHex::from_bytes([0x07; 64]),
            pq_algorithm: None,
            pq_authority_public_key: None,
            pq_signature: None,
        };
        let cert_json = to_canonical_json_string(&record).expect("serialize cert");
        let cert_rt: SignedCertificateRecord =
            serde_json::from_str(&cert_json).expect("deserialize cert");
        assert_eq!(record, cert_rt);
    }

    fn sample_midi_biometrics() -> MidiBiometricsAggregate {
        MidiBiometricsAggregate {
            total_enabled_notes: 64,
            disabled_notes_count: 2,
            out_of_loop_residual_notes_count: 1,
            mpe_expression_events_count: 0,
            velocity_mean: 92.0,
            velocity_std_dev: 11.5,
            off_velocity_mean: 64.0,
            off_velocity_std_dev: 5.0,
            velocity_deviation_mean: 2.0,
            velocity_deviation_nonzero_ratio: 0.25,
            unique_velocity_levels: 19,
            micro_timing_std_beats: 0.01,
            micro_timing_lag1_autocorr: 0.25,
            grid_snapped_note_ratio: 0.10,
        }
    }

    fn sample_provenance() -> SampleProvenanceRecord {
        SampleProvenanceRecord {
            sample_id_blake3: Blake3Hex::from_bytes([0x40; 32]),
            category: SampleCategory::Recorded,
            original_file_size: Some(1_024_000),
            original_crc: Some(0xdead_beef),
            last_mod_date_unix: Some(1_795_400_500),
            duration_seconds: 10.0,
            warp_markers: vec![WarpMarkerPoint {
                beat_time: 0.0,
                sec_time: 0.0,
            }],
            track_index: 1,
            clip_start_beat: 0.0,
            clip_end_beat: 20.0,
            has_take_lanes: true,
            bwf_bext: Some(BwfBextSummary {
                version: 1,
                origination_timestamp_utc: Some(1_795_400_490),
                time_reference_samples: 0,
                has_valid_temporal_coherence: true,
                has_non_empty_umid: true,
            }),
            preexisting_c2pa_generative: false,
        }
    }

    fn sample_normalized_session() -> NormalizedSession {
        NormalizedSession {
            schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
            host_daw: HostDawKind::AbletonLive,
            host_metadata: HostVersionInfo {
                creator: "Ableton Live 12.1".to_owned(),
                major_version: 12,
                minor_version: 1,
                schema_change_count: 7,
            },
            project_tree_blake3: Blake3Hex::from_bytes([0x10; 32]),
            topology: TopologyIntegrityReport {
                is_valid: true,
                next_pointee_id: 256,
                max_observed_pointee_id: 255,
                total_pointee_ids: 120,
                duplicate_pointee_ids_count: 0,
                out_of_bounds_pointee_ids_count: 0,
                automation_target_count: 18,
                modulation_target_count: 4,
                anomalies: vec![],
            },
            backup_chronology: vec![BackupDeltaSnapshot {
                snapshot_timestamp_utc: 1_795_400_000,
                snapshot_blake3: Blake3Hex::from_bytes([0x20; 32]),
                midi_tracks_count: 2,
                audio_tracks_count: 1,
                return_tracks_count: 1,
                group_tracks_count: 0,
                has_master_or_main_track: true,
                midi_tracks_delta: 1,
                audio_tracks_delta: 0,
                return_tracks_delta: 0,
                group_tracks_delta: 0,
                midi_note_events_count: 64,
                midi_note_events_delta: -4,
                automation_envelopes_count: 3,
                automation_envelopes_delta: 1,
                is_non_monotonic_step: true,
                pointee_id_continuity_ratio: Some(0.92),
            }],
            active_tracks: vec![AnonymizedTrackSummary {
                track_index: 0,
                kind: TrackKind::Midi,
                speaker_enabled: true,
                volume_linear: 0.85,
                routed_to_main_bus: true,
                non_empty_clip_count: 2,
                active_clip_spans: vec![ClipTimeSpan {
                    start_beat: 0.0,
                    end_beat: 32.0,
                    loop_start_beat: 0.0,
                    loop_end_beat: 8.0,
                }],
                automation_envelope_count: 2,
                automation_point_count: 16,
                has_take_lanes: false,
                take_lane_count: 0,
            }],
            midi_biometrics: sample_midi_biometrics(),
            active_plugins: vec![ActivePluginSignature {
                format: PluginFormat::AbletonNative,
                canonical_uid: "ableton-native:Operator".to_owned(),
                state_buffer_blake3: Some(Blake3Hex::from_bytes([0x30; 32])),
                track_index: 0,
                device_slot_index: 0,
            }],
            sample_provenances: vec![sample_provenance()],
            tempo_automation: TempoAutomationMap {
                initial_bpm: 124.0,
                points: vec![
                    TempoPoint {
                        beat: 0.0,
                        bpm: 124.0,
                    },
                    TempoPoint {
                        beat: 32.0,
                        bpm: 126.0,
                    },
                ],
            },
            local_midi_activity: vec![LocalMidiActivityEvent {
                track_index: 0,
                start_beat: 0.0,
                duration_beats: 1.0,
                midi_note: 60,
                velocity: 100.0,
                track_volume_linear: 0.85,
            }],
            historical_and_aux_plugin_uids: vec![],
        }
    }

    #[test]
    fn normalized_session_validates_and_roundtrips() {
        let session = sample_normalized_session();
        session.validate().expect("session valid");
        let encoded = to_canonical_json_string(&session).expect("serialize session");
        let decoded: NormalizedSession =
            serde_json::from_str(&encoded).expect("deserialize session");
        assert_eq!(session, decoded);
    }

    #[test]
    fn perceptual_fingerprint_and_stem_split_validation_rejects_bad_inputs() {
        let mut fp = PerceptualAudioFingerprint {
            algorithm: "veridaw-subband-energy-diff-v1".to_owned(),
            hop_seconds_x1000: 500,
            frame_count: 1,
            bit_blocks_hex: "00ffaa11".to_owned(),
        };
        fp.validate().expect("valid fp");

        fp.bit_blocks_hex = "AABB".to_owned();
        assert!(fp.validate().is_err());

        fp.bit_blocks_hex = "abc".to_owned();
        assert!(fp.validate().is_err());

        fp.bit_blocks_hex = "00".repeat(2049);
        assert!(fp.validate().is_err());

        let mut stem = StemSplitForensics {
            stem_count_evaluated: 3,
            linear_sum_residual_db: -30.0,
            mean_cross_stem_bleed: 0.72,
            stem_split_suspicion_score: 0.85,
        };
        stem.validate().expect("valid stem forensics");
        stem.stem_split_suspicion_score = f64::NAN;
        assert!(stem.validate().is_err());
    }

    #[test]
    fn class_b_comp_craft_designation_and_v1_backward_compat_roundtrip() {
        let salt = [0x3bu8; 32];
        let uid_comp = "vst2:53636c32";
        let h_comp = compute_salted_plugin_hash(&salt, uid_comp);
        let payload = PluginsRegistryPayload {
            schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
            registry_version: "2026.12.13-v5".to_owned(),
            published_at_utc: 1_796_800_000,
            salt_hex: hex::encode(salt),
            authority_key_id: "root-2026".to_owned(),
            entries: vec![SaltedRegistryEntry {
                salted_uid_blake3: h_comp,
                class: PluginClass::ClassBComp,
            }],
            pq_authority_key_id: None,
        };
        assert_eq!(
            payload.lookup_canonical_uid(uid_comp).expect("lookup"),
            Some(PluginClass::ClassBComp)
        );
        assert_eq!(
            serde_json::to_string(&PluginClass::ClassBComp).expect("ser"),
            "\"CLASS_B_COMP\""
        );
        assert_eq!(
            serde_json::to_string(&CraftDesignation::CoAssistedComposition).expect("ser"),
            "\"CO_ASSISTED_COMPOSITION\""
        );

        // Legacy v1 CertificatePayload JSON (no `craft_designation`) must deserialize identically
        // and omit `craft_designation` when re-serialized so Ed25519 signing bytes stay unchanged.
        let legacy_cert_json = r#"{
          "schema_version": "1.0.0",
          "certificate_id": "VDAW-2245EFC5762EE599",
          "pcm_audio_blake3": "1976d4ed6a12d88ae86589b08eb75101d43c493e2e2b1ec5d17cf484c6c09cb2",
          "als_project_tree_blake3": "9de78ff08c54fee2c7430828e4af62f7bcc5c25b610094ea67f9fbc851ec09c6",
          "digest_canonical_blake3": "2245efc5762ee5999ccb4326b44c1a31709c3cb992f323336acff7c6f89ba65a",
          "issued_at_utc": 1796242331,
          "status": "VALID",
          "tier": "BRONZE",
          "scoring_profile": "hardware_or_frozen",
          "score_total": 68,
          "registry_version": "2026.12.02-v2",
          "extractor_version_sha256": "a522b957eab285c80299d067ab7272c7f2001ecd5e6ed48f9fda386b4968a00b",
          "engine_logic_sha256": "bb0004fbcde864cc9e0db1579c8ef9721e327908d8a8b915893a6a89d8d07607",
          "has_class_b_assist_mention": false,
          "unclassified_plugin_count": 0,
          "authority_key_id": "veridaw-demo-showcase-v1"
        }"#;
        let legacy_payload: CertificatePayload =
            serde_json::from_str(legacy_cert_json).expect("legacy v1 cert deserialize");
        assert_eq!(legacy_payload.craft_designation, None);
        let reserialized = to_canonical_json_string(&legacy_payload).expect("re-serialize");
        assert!(!reserialized.contains("craft_designation"));
    }

    #[test]
    fn master_tap_witness_validates_rejects_tamper_and_keeps_v1_repro_core_unchanged() {
        let base_digest = sample_digest();
        let before_repro = base_digest.reproducible_core_blake3().expect("base repro");
        let ser_base = to_canonical_json_string(&base_digest).expect("ser base");
        assert!(!ser_base.contains("tap_witness_present"));
        assert!(!ser_base.contains("tap_r_global"));
        assert_eq!(
            serde_json::to_string(&ScoringProfile::MasterTapWitness).expect("profile"),
            "\"master_tap_witness\""
        );

        let mut witness = MasterTapWitness {
            schema_version: TAP_WITNESS_SCHEMA_VERSION.to_owned(),
            host_app: "Ableton Live".to_owned(),
            plugin_format: "VST3".to_owned(),
            session_nonce_hex: "11".repeat(32),
            sample_rate_hz: 48_000,
            duration_sec: 120.0,
            render_mode: "offline_bounce".to_owned(),
            bpm_min: 126.0,
            bpm_max: 126.0,
            beat_span_total: 252.0,
            daw_playhead_continuity_ratio: 1.0,
            window_sec: 4.0,
            quantized_pcm_root_blake3: Blake3Hex::from_bytes([0x44; 32]),
            window_rms_db: vec![-12.5, -10.2, -9.8],
            band1_log_rms: vec![-14.0, -13.1, -12.8],
            band2_log_rms: vec![-11.2, -10.5, -10.0],
            band3_log_rms: vec![-16.4, -15.8, -15.1],
            envelope_digest_blake3: Blake3Hex::from_bytes([0x00; 32]),
        };
        witness.envelope_digest_blake3 = witness
            .compute_envelope_digest_blake3()
            .expect("compute digest");
        witness.validate().expect("valid tap witness");
        assert_eq!(
            before_repro,
            base_digest.reproducible_core_blake3().expect("unchanged")
        );

        let mut tampered = witness.clone();
        tampered.band2_log_rms[1] = -3.0;
        assert!(tampered.validate().is_err());

        let mut tap_digest = base_digest.clone();
        tap_digest.structural_indicators.tap_witness_present = true;
        tap_digest
            .structural_indicators
            .tap_playhead_continuity_ratio = Some(1.0);
        tap_digest.structural_indicators.tap_witness_blake3 =
            Some(witness.canonical_witness_blake3().expect("witness blake3"));
        tap_digest.tap_r_global = Some(0.96);
        tap_digest.tap_band_correlations = Some(BandCorrelations {
            band1_low_20_150hz: 0.94,
            band2_mid_150_4000hz: 0.97,
            band3_high_4000_16000hz: 0.95,
            optimal_lag_seconds: 0.0,
        });
        assert_ne!(
            before_repro,
            tap_digest.reproducible_core_blake3().expect("tap repro")
        );
    }
}
