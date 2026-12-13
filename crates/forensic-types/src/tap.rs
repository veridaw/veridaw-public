//! Zero-click passive master bus witness contract (`veridaw.tap.v0.1`).
//!
//! Pure data contract with zero file or network I/O (`wasm32`-compatible).

use crate::error::ForensicTypeError;
use crate::{Blake3Hex, to_canonical_json_bytes};
use serde::{Deserialize, Serialize};

/// Current canonical schema identifier for `.vdawtap` sidecar witnesses.
pub const TAP_WITNESS_SCHEMA_VERSION: &str = "veridaw.tap.v0.1";

/// Maximum allowed `.vdawtap` JSON document size (`16 KiB`).
pub const MAX_TAP_WITNESS_JSON_BYTES: usize = 16 * 1024;

/// Maximum envelope bins supported (~100 minutes at `0.25 s` grid).
pub const MAX_TAP_ENVELOPE_BINS: usize = 24_000;

/// Portable passive DAW master-bus witness (`.vdawtap` sidecar, `< 16 KiB` JSON).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MasterTapWitness {
    pub schema_version: String,
    pub host_app: String,
    pub plugin_format: String,
    pub session_nonce_hex: String,
    pub sample_rate_hz: u32,
    pub duration_sec: f64,
    pub render_mode: String,
    pub bpm_min: f64,
    pub bpm_max: f64,
    pub beat_span_total: f64,
    pub daw_playhead_continuity_ratio: f64,
    pub window_sec: f64,
    pub quantized_pcm_root_blake3: Blake3Hex,
    pub window_rms_db: Vec<f64>,
    pub band1_log_rms: Vec<f64>,
    pub band2_log_rms: Vec<f64>,
    pub band3_log_rms: Vec<f64>,
    pub envelope_digest_blake3: Blake3Hex,
}

impl MasterTapWitness {
    /// Computes the deterministic domain-separated `BLAKE3` commitment over witness envelopes & metadata.
    pub fn compute_envelope_digest_blake3(&self) -> Result<Blake3Hex, ForensicTypeError> {
        #[derive(Serialize)]
        struct EnvelopeCommit<'a> {
            schema_version: &'a str,
            host_app: &'a str,
            plugin_format: &'a str,
            session_nonce_hex: &'a str,
            sample_rate_hz: u32,
            duration_q: i64,
            render_mode: &'a str,
            bpm_min_q: i64,
            bpm_max_q: i64,
            beat_span_q: i64,
            playhead_continuity_q: i64,
            window_sec_q: i64,
            quantized_pcm_root_blake3: &'a Blake3Hex,
            window_rms_db_q: Vec<i64>,
            band1_log_rms_q: Vec<i64>,
            band2_log_rms_q: Vec<i64>,
            band3_log_rms_q: Vec<i64>,
        }

        #[allow(clippy::cast_possible_truncation)]
        fn q2(v: f64) -> i64 {
            let norm = if v == 0.0 { 0.0 } else { v };
            (norm * 100.0).round().clamp(-9e15, 9e15) as i64
        }

        #[allow(clippy::cast_possible_truncation)]
        fn q4(v: f64) -> i64 {
            let norm = if v == 0.0 { 0.0 } else { v };
            (norm * 10_000.0).round().clamp(-9e15, 9e15) as i64
        }

        let commit = EnvelopeCommit {
            schema_version: &self.schema_version,
            host_app: &self.host_app,
            plugin_format: &self.plugin_format,
            session_nonce_hex: &self.session_nonce_hex,
            sample_rate_hz: self.sample_rate_hz,
            duration_q: q4(self.duration_sec),
            render_mode: &self.render_mode,
            bpm_min_q: q2(self.bpm_min),
            bpm_max_q: q2(self.bpm_max),
            beat_span_q: q4(self.beat_span_total),
            playhead_continuity_q: q4(self.daw_playhead_continuity_ratio),
            window_sec_q: q4(self.window_sec),
            quantized_pcm_root_blake3: &self.quantized_pcm_root_blake3,
            window_rms_db_q: self.window_rms_db.iter().copied().map(q2).collect(),
            band1_log_rms_q: self.band1_log_rms.iter().copied().map(q2).collect(),
            band2_log_rms_q: self.band2_log_rms.iter().copied().map(q2).collect(),
            band3_log_rms_q: self.band3_log_rms.iter().copied().map(q2).collect(),
        };

        let bytes = to_canonical_json_bytes(&commit)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"VERIDAW-TAP-WITNESS-V1\0");
        hasher.update(&bytes);
        Ok(Blake3Hex::from_bytes(*hasher.finalize().as_bytes()))
    }

    /// Computes canonical commitment hash over the serialized `MasterTapWitness`.
    pub fn canonical_witness_blake3(&self) -> Result<Blake3Hex, ForensicTypeError> {
        self.validate()?;
        let bytes = to_canonical_json_bytes(self)?;
        Ok(Blake3Hex::from_bytes(*blake3::hash(&bytes).as_bytes()))
    }

    /// Strictly validates bounds, non-empty identifiers, finite envelopes, byte cap, and digest integrity.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        if self.schema_version != TAP_WITNESS_SCHEMA_VERSION {
            return Err(ForensicTypeError::InvalidTapWitness {
                reason: "unsupported tap witness schema_version",
            });
        }
        if self.host_app.trim().is_empty()
            || self.plugin_format.trim().is_empty()
            || self.render_mode.trim().is_empty()
        {
            return Err(ForensicTypeError::InvalidTapWitness {
                reason: "empty host_app, plugin_format, or render_mode",
            });
        }
        if self.session_nonce_hex.len() != 64
            || !self
                .session_nonce_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ForensicTypeError::InvalidTapWitness {
                reason: "session_nonce_hex must be 64 lowercase hex chars",
            });
        }
        if self.sample_rate_hz < 8000 || self.sample_rate_hz > 384_000 {
            return Err(ForensicTypeError::InvalidTapWitness {
                reason: "sample_rate_hz out of valid range",
            });
        }
        for (field, val) in [
            ("MasterTapWitness.duration_sec", self.duration_sec),
            ("MasterTapWitness.bpm_min", self.bpm_min),
            ("MasterTapWitness.bpm_max", self.bpm_max),
            ("MasterTapWitness.beat_span_total", self.beat_span_total),
            (
                "MasterTapWitness.daw_playhead_continuity_ratio",
                self.daw_playhead_continuity_ratio,
            ),
            ("MasterTapWitness.window_sec", self.window_sec),
        ] {
            if !val.is_finite() {
                return Err(ForensicTypeError::NonFiniteFloat { field });
            }
        }
        if self.duration_sec <= 0.0
            || self.bpm_min <= 0.0
            || self.bpm_max < self.bpm_min
            || self.beat_span_total < 0.0
            || !(0.0..=1.0).contains(&self.daw_playhead_continuity_ratio)
            || self.window_sec <= 0.0
        {
            return Err(ForensicTypeError::InvalidTapWitness {
                reason: "transport/timing witness fields out of valid bounds",
            });
        }
        if self.band1_log_rms.is_empty()
            || self.band1_log_rms.len() != self.band2_log_rms.len()
            || self.band1_log_rms.len() != self.band3_log_rms.len()
            || self.band1_log_rms.len() > MAX_TAP_ENVELOPE_BINS
            || self.window_rms_db.is_empty()
            || self.window_rms_db.len() > MAX_TAP_ENVELOPE_BINS
        {
            return Err(ForensicTypeError::InvalidTapWitness {
                reason: "empty, mismatched, or oversized tap envelope vectors",
            });
        }
        for val in self
            .window_rms_db
            .iter()
            .chain(&self.band1_log_rms)
            .chain(&self.band2_log_rms)
            .chain(&self.band3_log_rms)
        {
            if !val.is_finite() {
                return Err(ForensicTypeError::NonFiniteFloat {
                    field: "MasterTapWitness.envelope_value",
                });
            }
        }

        let expected = self.compute_envelope_digest_blake3()?;
        if expected != self.envelope_digest_blake3 {
            return Err(ForensicTypeError::InvalidTapWitness {
                reason: "envelope_digest_blake3 mismatch",
            });
        }

        let json_len = serde_json::to_vec(self)?.len();
        if json_len > MAX_TAP_WITNESS_JSON_BYTES {
            return Err(ForensicTypeError::InvalidTapWitness {
                reason: "serialized witness exceeds 16 KiB cap",
            });
        }
        Ok(())
    }
}
