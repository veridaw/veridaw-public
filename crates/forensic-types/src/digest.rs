//! Zero-knowledge exportable audit summary (`ForensicDigest`, ~15 KiB canonical JSON).

use crate::error::ForensicTypeError;
use crate::session::{HostDawKind, MidiBiometricsAggregate, SampleCategory};
use crate::spectral::LatentSpectralTelemetry;
use crate::{Blake3Hex, C2PA_AUDIT_ASSERTION_LABEL, Sha256Hex, to_canonical_json_bytes};
use serde::{Deserialize, Serialize};

/// Format summary of the decoded master PCM stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PcmFormatSummary {
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub total_frames: u64,
    pub duration_seconds: f64,
}

impl PcmFormatSummary {
    /// Validates finite duration.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        if !self.duration_seconds.is_finite() {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "PcmFormatSummary.duration_seconds",
            });
        }
        Ok(())
    }
}

/// Band-wise Pearson correlations and optimal alignment lag (`±15.0 s`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BandCorrelations {
    pub band1_low_20_150hz: f64,
    pub band2_mid_150_4000hz: f64,
    pub band3_high_4000_16000hz: f64,
    pub optimal_lag_seconds: f64,
}

impl BandCorrelations {
    /// Validates finite correlation coefficients and lag.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        for (field, val) in [
            (
                "BandCorrelations.band1_low_20_150hz",
                self.band1_low_20_150hz,
            ),
            (
                "BandCorrelations.band2_mid_150_4000hz",
                self.band2_mid_150_4000hz,
            ),
            (
                "BandCorrelations.band3_high_4000_16000hz",
                self.band3_high_4000_16000hz,
            ),
            (
                "BandCorrelations.optimal_lag_seconds",
                self.optimal_lag_seconds,
            ),
        ] {
            if !val.is_finite() {
                return Err(ForensicTypeError::NonFiniteFloat { field });
            }
        }
        Ok(())
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(v: &bool) -> bool {
    !*v
}

/// Aggregated plugin classification counts against the salted `plugins_registry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginClassificationSummary {
    pub class_a_count: u32,
    pub class_b_count: u32,
    pub class_c_count: u32,
    pub class_b_salted_hashes: Vec<Blake3Hex>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub class_b_comp_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub class_b_comp_salted_hashes: Vec<Blake3Hex>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub historical_class_b_count: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub historical_class_b_comp_count: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub historical_class_c_count: u32,
    /// Share of active MIDI/instrument tracks using a `ClassBComp` assistant in basis points (`0..=10000`).
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub class_b_comp_track_ratio_bp: u16,
}

/// Compact zero-knowledge forensics detecting stem-splitter laundering across Arrangement clips.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct StemSplitForensics {
    pub stem_count_evaluated: u32,
    pub linear_sum_residual_db: f64,
    pub mean_cross_stem_bleed: f64,
    pub stem_split_suspicion_score: f64,
}

impl StemSplitForensics {
    /// Validates that all stem-split forensic metrics are finite.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        for (field, val) in [
            (
                "StemSplitForensics.linear_sum_residual_db",
                self.linear_sum_residual_db,
            ),
            (
                "StemSplitForensics.mean_cross_stem_bleed",
                self.mean_cross_stem_bleed,
            ),
            (
                "StemSplitForensics.stem_split_suspicion_score",
                self.stem_split_suspicion_score,
            ),
        ] {
            if !val.is_finite() {
                return Err(ForensicTypeError::NonFiniteFloat { field });
            }
        }
        Ok(())
    }
}

/// Compact transcoding-resilient perceptual audio fingerprint (`<= 2 KiB`, zero audio leakage).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerceptualAudioFingerprint {
    pub algorithm: String,
    pub hop_seconds_x1000: u32,
    pub frame_count: u32,
    pub bit_blocks_hex: String,
}

impl PerceptualAudioFingerprint {
    /// Maximum lowercase hex length allowed (`4096` chars = `2048` raw bytes = `512` 32-bit frames).
    pub const MAX_HEX_LEN: usize = 4096;

    /// Validates algorithm name, hop rate, frame count, and lowercase even-length hex encoding.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        if self.algorithm.trim().is_empty() {
            return Err(ForensicTypeError::InvalidPerceptualFingerprint {
                reason: "algorithm must be non-empty",
            });
        }
        if self.hop_seconds_x1000 == 0 {
            return Err(ForensicTypeError::InvalidPerceptualFingerprint {
                reason: "hop_seconds_x1000 must be strictly positive",
            });
        }
        let len = self.bit_blocks_hex.len();
        if len > Self::MAX_HEX_LEN {
            return Err(ForensicTypeError::InvalidPerceptualFingerprint {
                reason: "bit_blocks_hex exceeds 4096 hex chars",
            });
        }
        if len % 2 != 0 {
            return Err(ForensicTypeError::InvalidPerceptualFingerprint {
                reason: "bit_blocks_hex must have even length",
            });
        }
        if !self
            .bit_blocks_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ForensicTypeError::InvalidPerceptualFingerprint {
                reason: "bit_blocks_hex must be lowercase hex",
            });
        }
        Ok(())
    }
}

/// Raw aggregated structural metrics exported for authority scoring (no names, paths, or notes).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StructuralIndicators {
    pub topology_valid: bool,
    pub topology_anomaly_count: u32,
    pub next_pointee_id: u64,
    pub backup_snapshot_count: u32,
    pub backup_distinct_timestamps_count: u32,
    pub backup_non_monotonic_steps: u32,
    pub backup_span_seconds: i64,
    pub active_midi_tracks: u32,
    pub active_audio_tracks: u32,
    pub active_return_tracks: u32,
    pub active_group_tracks: u32,
    pub total_automation_envelopes: u64,
    pub total_automation_points: u64,
    pub midi_biometrics: MidiBiometricsAggregate,
    pub recorded_energy_ratio: f64,
    pub freeze_energy_ratio: f64,
    pub imported_energy_ratio: f64,
    pub valid_bwf_recorded_count: u32,
    pub take_lanes_total_count: u32,
    pub long_samples_over_8s_count: u32,
    pub preexisting_c2pa_generative_detected: bool,
    /// Minimum observed `PointeeId` continuity ratio across backup transitions (`None` if `< 1` transition).
    #[serde(default)]
    pub backup_min_pointee_continuity: Option<f64>,
    /// Anti-stem-splitter forensic summary across multi-stem arrangements (`None` if `< 2` clips).
    #[serde(default)]
    pub stem_split_forensics: Option<StemSplitForensics>,
    /// Maximum fraction `[0.0, 1.0]` of final MIDI notes appearing in a single backup transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_max_single_step_note_surge_ratio: Option<f64>,
    /// Number of exported individual DAW stems (`--stems-dir` or browser folder) evaluated.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub exported_stems_count: u32,
    /// Rhythmic/envelope MIDI-onset-vs-Master correlation (`[-1.0, 1.0]`) for zero-manipulation DAW proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub midi_onset_correlation: Option<f64>,
    /// Whether a `VeriDAW Tap` passive master-bus witness (`.vdawtap`) was supplied and checked.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tap_witness_present: bool,
    /// Transport playhead continuity ratio `[0.0, 1.0]` reported by the passive DAW tap plugin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap_playhead_continuity_ratio: Option<f64>,
    /// Canonical `BLAKE3` commitment over the verified `.vdawtap` witness document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap_witness_blake3: Option<Blake3Hex>,
}

impl StructuralIndicators {
    /// Validates finite energy ratios and nested MIDI biometrics.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        self.midi_biometrics.validate()?;
        for (field, val) in [
            (
                "StructuralIndicators.recorded_energy_ratio",
                self.recorded_energy_ratio,
            ),
            (
                "StructuralIndicators.freeze_energy_ratio",
                self.freeze_energy_ratio,
            ),
            (
                "StructuralIndicators.imported_energy_ratio",
                self.imported_energy_ratio,
            ),
        ] {
            if !val.is_finite() {
                return Err(ForensicTypeError::NonFiniteFloat { field });
            }
        }
        if let Some(cont) = self.backup_min_pointee_continuity
            && !cont.is_finite()
        {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "StructuralIndicators.backup_min_pointee_continuity",
            });
        }
        if let Some(stem_fp) = &self.stem_split_forensics {
            stem_fp.validate()?;
        }
        if let Some(surge) = self.backup_max_single_step_note_surge_ratio
            && !surge.is_finite()
        {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "StructuralIndicators.backup_max_single_step_note_surge_ratio",
            });
        }
        if let Some(midi_onset) = self.midi_onset_correlation
            && !midi_onset.is_finite()
        {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "StructuralIndicators.midi_onset_correlation",
            });
        }
        if let Some(cont) = self.tap_playhead_continuity_ratio
            && (!cont.is_finite() || !(0.0..=1.0).contains(&cont))
        {
            return Err(ForensicTypeError::InvalidTapWitness {
                reason: "tap_playhead_continuity_ratio out of [0.0, 1.0]",
            });
        }
        Ok(())
    }
}

/// Compact spectral telemetry entry for a referenced sample exceeding `8.0 s`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LongSampleSpectralEntry {
    pub sample_id_blake3: Blake3Hex,
    pub category: SampleCategory,
    pub duration_seconds: f64,
    pub preexisting_c2pa_generative: bool,
    pub telemetry: LatentSpectralTelemetry,
}

impl LongSampleSpectralEntry {
    /// Validates duration finiteness and nested 32-scalar spectral telemetry.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        if !self.duration_seconds.is_finite() {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "LongSampleSpectralEntry.duration_seconds",
            });
        }
        self.telemetry.validate()
    }
}

/// Zero-knowledge forensic digest (~15 KiB canonical JSON) exported by the musician workstation.
///
/// Strictly excludes MIDI notes, raw PCM samples, local filesystem paths, and track names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForensicDigest {
    pub schema_version: String,
    pub assertion_label: String,
    pub audit_timestamp_utc: i64,
    pub pcm_audio_blake3: Blake3Hex,
    pub pcm_format: PcmFormatSummary,
    pub als_project_tree_blake3: Blake3Hex,
    pub extractor_version: String,
    pub extractor_version_sha256: Sha256Hex,
    pub registry_version: String,
    pub registry_salt_hex: String,
    pub host_daw: HostDawKind,
    pub host_version_major: u32,
    pub host_version_minor: u32,
    pub plugin_classification: PluginClassificationSummary,
    pub unclassified_plugin_uids: Vec<String>,
    pub r_global_correlation: f64,
    pub band_correlations: BandCorrelations,
    pub structural_indicators: StructuralIndicators,
    pub master_spectral_telemetry: LatentSpectralTelemetry,
    pub long_sample_telemetries: Vec<LongSampleSpectralEntry>,
    /// Optional transcoding-resilient perceptual audio fingerprint for lossy stream matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perceptual_fingerprint: Option<PerceptualAudioFingerprint>,
    /// Optional mastering-resilient log-RMS global correlation (`[-1.0, 1.0]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_rms_r_global: Option<f64>,
    /// Optional mastering-resilient log-RMS per-band correlations (`20-150`, `150-4000`, `4000-16000 Hz`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_rms_band_correlations: Option<BandCorrelations>,
    /// Optional correlation `[0.0..1.0]` against a passive `VeriDAW Tap` master-bus witness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap_r_global: Option<f64>,
    /// Optional per-band correlations against a passive `VeriDAW Tap` master-bus witness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap_band_correlations: Option<BandCorrelations>,
}

impl ForensicDigest {
    /// Validates assertion label, finite numbers, and all nested spectral telemetry blocks.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        if self.assertion_label != C2PA_AUDIT_ASSERTION_LABEL {
            return Err(ForensicTypeError::InvalidAssertionLabel {
                expected: C2PA_AUDIT_ASSERTION_LABEL,
                actual: self.assertion_label.clone(),
            });
        }
        if !self.r_global_correlation.is_finite() {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "ForensicDigest.r_global_correlation",
            });
        }
        self.pcm_format.validate()?;
        self.band_correlations.validate()?;
        self.structural_indicators.validate()?;
        self.master_spectral_telemetry.validate()?;
        for entry in &self.long_sample_telemetries {
            entry.validate()?;
        }
        if let Some(fp) = &self.perceptual_fingerprint {
            fp.validate()?;
        }
        if let Some(log_r) = self.log_rms_r_global
            && !log_r.is_finite()
        {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "ForensicDigest.log_rms_r_global",
            });
        }
        if let Some(log_bands) = &self.log_rms_band_correlations {
            log_bands.validate()?;
        }
        if let Some(tap_r) = self.tap_r_global
            && !tap_r.is_finite()
        {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "ForensicDigest.tap_r_global",
            });
        }
        if let Some(tap_bands) = &self.tap_band_correlations {
            tap_bands.validate()?;
        }
        Ok(())
    }

    /// Computes the canonical `BLAKE3` digest over the deterministic JSON representation.
    pub fn canonical_digest_blake3(&self) -> Result<Blake3Hex, ForensicTypeError> {
        self.validate()?;
        let bytes = to_canonical_json_bytes(self)?;
        Ok(Blake3Hex::from_bytes(*blake3::hash(&bytes).as_bytes()))
    }

    /// Computes a cross-platform, cross-architecture reproducible `BLAKE3` commitment over all
    /// deterministic forensic outputs (`VERIDAW-REPRO-CORE-V1`).
    ///
    /// Excludes run-specific fields (`audit_timestamp_utc`, `extractor_version`,
    /// `extractor_version_sha256`, `registry_salt_hex`, `class_b_salted_hashes`) and quantizes
    /// floating-point metrics (`1e6` for `f64`, `1e4` for `LatentSpectralTelemetry` `f32`) with
    /// canonical `-0.0` normalization to absorb `1-2 ULP` `libm` differences across native and `wasm32`.
    #[allow(clippy::too_many_lines)]
    pub fn reproducible_core_blake3(&self) -> Result<Blake3Hex, ForensicTypeError> {
        #[allow(clippy::cast_possible_truncation)]
        fn q64(v: f64) -> i64 {
            let norm = if v == 0.0 { 0.0 } else { v };
            (norm * 1_000_000.0).round().clamp(-9e15, 9e15) as i64
        }
        #[allow(clippy::cast_possible_truncation)]
        fn q32(v: f32) -> i64 {
            let d = f64::from(if v == 0.0 { 0.0 } else { v });
            (d * 10_000.0).round().clamp(-9e15, 9e15) as i64
        }

        #[derive(Serialize)]
        struct ReproTelemetry([i64; 32]);

        #[derive(Serialize)]
        struct ReproLongSample<'a> {
            sample_id_blake3: &'a Blake3Hex,
            category: SampleCategory,
            duration_q64: i64,
            preexisting_c2pa_generative: bool,
            telemetry: ReproTelemetry,
        }

        #[derive(Serialize)]
        struct ReproStemSplit {
            stem_count_evaluated: u32,
            linear_sum_residual_db_q64: i64,
            mean_cross_stem_bleed_q64: i64,
            stem_split_suspicion_score_q64: i64,
        }

        #[derive(Serialize)]
        struct ReproBandCorrelations {
            band1: i64,
            band2: i64,
            band3: i64,
            optimal_lag: i64,
        }

        #[derive(Serialize)]
        struct ReproCore<'a> {
            schema_version: &'a str,
            assertion_label: &'a str,
            pcm_audio_blake3: &'a Blake3Hex,
            pcm_sample_rate_hz: u32,
            pcm_channels: u16,
            pcm_total_frames: u64,
            pcm_duration_q64: i64,
            als_project_tree_blake3: &'a Blake3Hex,
            registry_version: &'a str,
            host_daw: HostDawKind,
            host_version_major: u32,
            host_version_minor: u32,
            class_a_count: u32,
            class_b_count: u32,
            class_c_count: u32,
            #[serde(skip_serializing_if = "is_zero_u32")]
            class_b_comp_count: u32,
            #[serde(skip_serializing_if = "is_zero_u32")]
            historical_class_b_count: u32,
            #[serde(skip_serializing_if = "is_zero_u32")]
            historical_class_b_comp_count: u32,
            #[serde(skip_serializing_if = "is_zero_u32")]
            historical_class_c_count: u32,
            #[serde(skip_serializing_if = "is_zero_u16")]
            class_b_comp_track_ratio_bp: u16,
            unclassified_plugin_uids: Vec<&'a str>,
            r_global_q64: i64,
            band1_q64: i64,
            band2_q64: i64,
            band3_q64: i64,
            optimal_lag_q64: i64,
            topology_valid: bool,
            topology_anomaly_count: u32,
            next_pointee_id: u64,
            backup_snapshot_count: u32,
            backup_distinct_timestamps_count: u32,
            backup_non_monotonic_steps: u32,
            backup_span_seconds: i64,
            active_midi_tracks: u32,
            active_audio_tracks: u32,
            active_return_tracks: u32,
            active_group_tracks: u32,
            total_automation_envelopes: u64,
            total_automation_points: u64,
            total_enabled_notes: u64,
            disabled_notes_count: u64,
            out_of_loop_residual_notes_count: u64,
            mpe_expression_events_count: u64,
            velocity_mean_q64: i64,
            velocity_std_dev_q64: i64,
            off_velocity_mean_q64: i64,
            off_velocity_std_dev_q64: i64,
            velocity_deviation_mean_q64: i64,
            velocity_deviation_nonzero_ratio_q64: i64,
            unique_velocity_levels: u32,
            micro_timing_std_beats_q64: i64,
            micro_timing_lag1_autocorr_q64: i64,
            #[serde(skip_serializing_if = "Option::is_none")]
            grid_snapped_note_ratio_q64: Option<i64>,
            recorded_energy_ratio_q64: i64,
            freeze_energy_ratio_q64: i64,
            imported_energy_ratio_q64: i64,
            valid_bwf_recorded_count: u32,
            take_lanes_total_count: u32,
            long_samples_over_8s_count: u32,
            preexisting_c2pa_generative_detected: bool,
            backup_min_pointee_continuity_q64: Option<i64>,
            stem_split_forensics: Option<ReproStemSplit>,
            #[serde(skip_serializing_if = "Option::is_none")]
            backup_max_single_step_note_surge_ratio_q64: Option<i64>,
            #[serde(skip_serializing_if = "is_zero_u32")]
            exported_stems_count: u32,
            #[serde(skip_serializing_if = "Option::is_none")]
            midi_onset_correlation_q64: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            log_rms_r_global_q64: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            log_rms_band_correlations: Option<ReproBandCorrelations>,
            #[serde(skip_serializing_if = "is_false")]
            tap_witness_present: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            tap_playhead_continuity_ratio_q64: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            tap_witness_blake3: Option<&'a Blake3Hex>,
            #[serde(skip_serializing_if = "Option::is_none")]
            tap_r_global_q64: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            tap_band_correlations: Option<ReproBandCorrelations>,
            master_spectral_telemetry: ReproTelemetry,
            long_sample_telemetries: Vec<ReproLongSample<'a>>,
            perceptual_fingerprint: Option<&'a PerceptualAudioFingerprint>,
        }

        self.validate()?;

        let mut unclassified: Vec<&str> = self
            .unclassified_plugin_uids
            .iter()
            .map(String::as_str)
            .collect();
        unclassified.sort_unstable();

        let mut sorted_long: Vec<&LongSampleSpectralEntry> =
            self.long_sample_telemetries.iter().collect();
        sorted_long.sort_by(|a, b| a.sample_id_blake3.cmp(&b.sample_id_blake3));

        let long_entries = sorted_long
            .into_iter()
            .map(|entry| ReproLongSample {
                sample_id_blake3: &entry.sample_id_blake3,
                category: entry.category,
                duration_q64: q64(entry.duration_seconds),
                preexisting_c2pa_generative: entry.preexisting_c2pa_generative,
                telemetry: ReproTelemetry(entry.telemetry.to_scalar_array().map(q32)),
            })
            .collect();

        let ind = &self.structural_indicators;
        let bio = &ind.midi_biometrics;
        let core = ReproCore {
            schema_version: &self.schema_version,
            assertion_label: &self.assertion_label,
            pcm_audio_blake3: &self.pcm_audio_blake3,
            pcm_sample_rate_hz: self.pcm_format.sample_rate_hz,
            pcm_channels: self.pcm_format.channels,
            pcm_total_frames: self.pcm_format.total_frames,
            pcm_duration_q64: q64(self.pcm_format.duration_seconds),
            als_project_tree_blake3: &self.als_project_tree_blake3,
            registry_version: &self.registry_version,
            host_daw: self.host_daw,
            host_version_major: self.host_version_major,
            host_version_minor: self.host_version_minor,
            class_a_count: self.plugin_classification.class_a_count,
            class_b_count: self.plugin_classification.class_b_count,
            class_c_count: self.plugin_classification.class_c_count,
            class_b_comp_count: self.plugin_classification.class_b_comp_count,
            historical_class_b_count: self.plugin_classification.historical_class_b_count,
            historical_class_b_comp_count: self.plugin_classification.historical_class_b_comp_count,
            historical_class_c_count: self.plugin_classification.historical_class_c_count,
            class_b_comp_track_ratio_bp: self.plugin_classification.class_b_comp_track_ratio_bp,
            unclassified_plugin_uids: unclassified,
            r_global_q64: q64(self.r_global_correlation),
            band1_q64: q64(self.band_correlations.band1_low_20_150hz),
            band2_q64: q64(self.band_correlations.band2_mid_150_4000hz),
            band3_q64: q64(self.band_correlations.band3_high_4000_16000hz),
            optimal_lag_q64: q64(self.band_correlations.optimal_lag_seconds),
            topology_valid: ind.topology_valid,
            topology_anomaly_count: ind.topology_anomaly_count,
            next_pointee_id: ind.next_pointee_id,
            backup_snapshot_count: ind.backup_snapshot_count,
            backup_distinct_timestamps_count: ind.backup_distinct_timestamps_count,
            backup_non_monotonic_steps: ind.backup_non_monotonic_steps,
            backup_span_seconds: ind.backup_span_seconds,
            active_midi_tracks: ind.active_midi_tracks,
            active_audio_tracks: ind.active_audio_tracks,
            active_return_tracks: ind.active_return_tracks,
            active_group_tracks: ind.active_group_tracks,
            total_automation_envelopes: ind.total_automation_envelopes,
            total_automation_points: ind.total_automation_points,
            total_enabled_notes: bio.total_enabled_notes,
            disabled_notes_count: bio.disabled_notes_count,
            out_of_loop_residual_notes_count: bio.out_of_loop_residual_notes_count,
            mpe_expression_events_count: bio.mpe_expression_events_count,
            velocity_mean_q64: q64(bio.velocity_mean),
            velocity_std_dev_q64: q64(bio.velocity_std_dev),
            off_velocity_mean_q64: q64(bio.off_velocity_mean),
            off_velocity_std_dev_q64: q64(bio.off_velocity_std_dev),
            velocity_deviation_mean_q64: q64(bio.velocity_deviation_mean),
            velocity_deviation_nonzero_ratio_q64: q64(bio.velocity_deviation_nonzero_ratio),
            unique_velocity_levels: bio.unique_velocity_levels,
            micro_timing_std_beats_q64: q64(bio.micro_timing_std_beats),
            micro_timing_lag1_autocorr_q64: q64(bio.micro_timing_lag1_autocorr),
            grid_snapped_note_ratio_q64: (bio.grid_snapped_note_ratio > 0.0)
                .then(|| q64(bio.grid_snapped_note_ratio)),
            recorded_energy_ratio_q64: q64(ind.recorded_energy_ratio),
            freeze_energy_ratio_q64: q64(ind.freeze_energy_ratio),
            imported_energy_ratio_q64: q64(ind.imported_energy_ratio),
            valid_bwf_recorded_count: ind.valid_bwf_recorded_count,
            take_lanes_total_count: ind.take_lanes_total_count,
            long_samples_over_8s_count: ind.long_samples_over_8s_count,
            preexisting_c2pa_generative_detected: ind.preexisting_c2pa_generative_detected,
            backup_min_pointee_continuity_q64: ind.backup_min_pointee_continuity.map(q64),
            stem_split_forensics: ind.stem_split_forensics.as_ref().map(|sf| ReproStemSplit {
                stem_count_evaluated: sf.stem_count_evaluated,
                linear_sum_residual_db_q64: q64(sf.linear_sum_residual_db),
                mean_cross_stem_bleed_q64: q64(sf.mean_cross_stem_bleed),
                stem_split_suspicion_score_q64: q64(sf.stem_split_suspicion_score),
            }),
            backup_max_single_step_note_surge_ratio_q64: ind
                .backup_max_single_step_note_surge_ratio
                .map(q64),
            exported_stems_count: ind.exported_stems_count,
            midi_onset_correlation_q64: ind.midi_onset_correlation.map(q64),
            log_rms_r_global_q64: self.log_rms_r_global.map(q64),
            log_rms_band_correlations: self.log_rms_band_correlations.as_ref().map(|b| {
                ReproBandCorrelations {
                    band1: q64(b.band1_low_20_150hz),
                    band2: q64(b.band2_mid_150_4000hz),
                    band3: q64(b.band3_high_4000_16000hz),
                    optimal_lag: q64(b.optimal_lag_seconds),
                }
            }),
            tap_witness_present: ind.tap_witness_present,
            tap_playhead_continuity_ratio_q64: ind.tap_playhead_continuity_ratio.map(q64),
            tap_witness_blake3: ind.tap_witness_blake3.as_ref(),
            tap_r_global_q64: self.tap_r_global.map(q64),
            tap_band_correlations: self.tap_band_correlations.as_ref().map(|b| {
                ReproBandCorrelations {
                    band1: q64(b.band1_low_20_150hz),
                    band2: q64(b.band2_mid_150_4000hz),
                    band3: q64(b.band3_high_4000_16000hz),
                    optimal_lag: q64(b.optimal_lag_seconds),
                }
            }),
            master_spectral_telemetry: ReproTelemetry(
                self.master_spectral_telemetry.to_scalar_array().map(q32),
            ),
            long_sample_telemetries: long_entries,
            perceptual_fingerprint: self.perceptual_fingerprint.as_ref(),
        };

        let bytes = to_canonical_json_bytes(&core)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"VERIDAW-REPRO-CORE-V1\0");
        hasher.update(&bytes);
        Ok(Blake3Hex::from_bytes(*hasher.finalize().as_bytes()))
    }
}
