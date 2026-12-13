//! Host-agnostic normalized session model (`NormalizedSession`) held strictly in local RAM.

use crate::Blake3Hex;
use crate::error::ForensicTypeError;
use serde::{Deserialize, Serialize};

/// Supported DAW project sources. Designed for future `Reaper` (`.rpp`) and `.dawproject` adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostDawKind {
    AbletonLive,
    Reaper,
    DawProject,
}

/// Host application version metadata extracted from the root project element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostVersionInfo {
    pub creator: String,
    pub major_version: u32,
    /// Schema-family minor version as encoded in the project header (e.g. Live 12.2 writes
    /// `MinorVersion="12.0_12203"` -> `0`). Kept frozen because it is part of the signed
    /// reproducible digest core; use [`HostVersionInfo::display_version`] for user-facing output.
    pub minor_version: u32,
    pub schema_change_count: u32,
}

impl HostVersionInfo {
    /// Human-readable application version for diagnostics (e.g. `"12.2"`, `"11.3.10"`).
    ///
    /// Derived from the `Creator` attribute (`"Ableton Live 12.2"`), which carries the real
    /// application release, whereas `MinorVersion` only carries the schema family. Falls back to
    /// `"{major}.{minor}"` when `Creator` is absent or does not start with a numeric version.
    #[must_use]
    pub fn display_version(&self) -> String {
        let from_creator = self
            .creator
            .split("Live ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
            .filter(|v| v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.'));
        match from_creator {
            Some(v) => v.to_owned(),
            None => format!("{}.{}", self.major_version, self.minor_version),
        }
    }
}

/// Classification of internal XML graph topology anomalies (e.g. scripted XML grafting).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyAnomalyKind {
    DuplicatePointeeId,
    PointeeIdExceedsNextPointeeId,
    MissingNextPointeeId,
    AutomationTargetOutOfBounds,
    ModulationTargetOutOfBounds,
    AbnormalIdDiscontinuity,
}

/// Individual topology integrity anomaly recorded while streaming the project graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyAnomaly {
    pub kind: TopologyAnomalyKind,
    pub observed_id: u64,
    pub next_pointee_id: u64,
}

/// Aggregated internal graph topology verification report (`PointeeId` / target bounds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyIntegrityReport {
    pub is_valid: bool,
    pub next_pointee_id: u64,
    pub max_observed_pointee_id: u64,
    pub total_pointee_ids: u64,
    pub duplicate_pointee_ids_count: u64,
    pub out_of_bounds_pointee_ids_count: u64,
    pub automation_target_count: u64,
    pub modulation_target_count: u64,
    pub anomalies: Vec<TopologyAnomaly>,
}

/// Chronological differential snapshot computed across `Backup/` project iterations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupDeltaSnapshot {
    /// UTC Unix timestamp (seconds) from the `Backup/` filename or file metadata.
    pub snapshot_timestamp_utc: i64,
    /// `BLAKE3` hash of the canonically decompressed `.als` XML stream.
    pub snapshot_blake3: Blake3Hex,
    pub midi_tracks_count: u32,
    pub audio_tracks_count: u32,
    pub return_tracks_count: u32,
    pub group_tracks_count: u32,
    pub has_master_or_main_track: bool,
    pub midi_tracks_delta: i32,
    pub audio_tracks_delta: i32,
    pub return_tracks_delta: i32,
    pub group_tracks_delta: i32,
    pub midi_note_events_count: u64,
    pub midi_note_events_delta: i64,
    pub automation_envelopes_count: u64,
    pub automation_envelopes_delta: i64,
    /// True when the differential transition involves non-monotonic deletions/edits.
    pub is_non_monotonic_step: bool,
    /// `PointeeId` continuity ratio (`|prev ∩ curr| / |prev|`) across consecutive snapshots (`None` for first).
    #[serde(default)]
    pub pointee_id_continuity_ratio: Option<f64>,
}

/// Normalized track category covering Ableton Live 10/11 (`MasterTrack`) and 12 (`MainTrack`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackKind {
    Midi,
    Audio,
    Return,
    Group,
    MasterOrMain,
}

/// Arrangement clip time interval measured in project beats.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClipTimeSpan {
    pub start_beat: f64,
    pub end_beat: f64,
    pub loop_start_beat: f64,
    pub loop_end_beat: f64,
}

impl ClipTimeSpan {
    /// Validates that all beat coordinates are finite numbers.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        for (field, val) in [
            ("ClipTimeSpan.start_beat", self.start_beat),
            ("ClipTimeSpan.end_beat", self.end_beat),
            ("ClipTimeSpan.loop_start_beat", self.loop_start_beat),
            ("ClipTimeSpan.loop_end_beat", self.loop_end_beat),
        ] {
            if !val.is_finite() {
                return Err(ForensicTypeError::NonFiniteFloat { field });
            }
        }
        Ok(())
    }
}

/// Aggregated statistical MIDI micro-biometrics (no individual notes or pitches leave the host).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MidiBiometricsAggregate {
    pub total_enabled_notes: u64,
    pub disabled_notes_count: u64,
    pub out_of_loop_residual_notes_count: u64,
    pub mpe_expression_events_count: u64,
    pub velocity_mean: f64,
    pub velocity_std_dev: f64,
    pub off_velocity_mean: f64,
    pub off_velocity_std_dev: f64,
    pub velocity_deviation_mean: f64,
    pub velocity_deviation_nonzero_ratio: f64,
    pub unique_velocity_levels: u32,
    pub micro_timing_std_beats: f64,
    /// Lag-1 Pearson autocorrelation `[-1.0, 1.0]` of chronological signed micro-timing deviations.
    #[serde(default)]
    pub micro_timing_lag1_autocorr: f64,
    /// Fraction `[0.0, 1.0]` of enabled MIDI notes aligned to the 1/16th grid within `1e-4` beats.
    #[serde(default)]
    pub grid_snapped_note_ratio: f64,
}

impl MidiBiometricsAggregate {
    /// Validates that all statistical MIDI biometric floats are finite.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        for (field, val) in [
            ("MidiBiometricsAggregate.velocity_mean", self.velocity_mean),
            (
                "MidiBiometricsAggregate.velocity_std_dev",
                self.velocity_std_dev,
            ),
            (
                "MidiBiometricsAggregate.off_velocity_mean",
                self.off_velocity_mean,
            ),
            (
                "MidiBiometricsAggregate.off_velocity_std_dev",
                self.off_velocity_std_dev,
            ),
            (
                "MidiBiometricsAggregate.velocity_deviation_mean",
                self.velocity_deviation_mean,
            ),
            (
                "MidiBiometricsAggregate.velocity_deviation_nonzero_ratio",
                self.velocity_deviation_nonzero_ratio,
            ),
            (
                "MidiBiometricsAggregate.micro_timing_std_beats",
                self.micro_timing_std_beats,
            ),
            (
                "MidiBiometricsAggregate.micro_timing_lag1_autocorr",
                self.micro_timing_lag1_autocorr,
            ),
            (
                "MidiBiometricsAggregate.grid_snapped_note_ratio",
                self.grid_snapped_note_ratio,
            ),
        ] {
            if !val.is_finite() {
                return Err(ForensicTypeError::NonFiniteFloat { field });
            }
        }
        Ok(())
    }
}

/// Supported plugin / instrument binary container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginFormat {
    Vst2,
    Vst3,
    AudioUnit,
    AbletonNative,
    MaxForLive,
}

/// Binary signature of an active device located on an audible track routed to the main bus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivePluginSignature {
    pub format: PluginFormat,
    /// Canonical binary UID (`vst2:<hex>`, `vst3:<fuid>`, `au:<mfr>:<type>:<sub_type>`,
    /// `ableton-native:<Name>`, or `m4l-amxd:<blake3>`).
    pub canonical_uid: String,
    /// `BLAKE3` hash of the preset/state `Buffer` or `.amxd` binary payload.
    pub state_buffer_blake3: Option<Blake3Hex>,
    pub track_index: u32,
    pub device_slot_index: u32,
}

/// Provenance bucket derived from the Ableton project `Samples/` tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleCategory {
    Recorded,
    Imported,
    ProcessedFreeze,
    Other,
}

/// Audio warp anchor linking project beats to sample time in seconds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WarpMarkerPoint {
    pub beat_time: f64,
    pub sec_time: f64,
}

impl WarpMarkerPoint {
    /// Validates that both `beat_time` and `sec_time` are finite.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        if !self.beat_time.is_finite() {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "WarpMarkerPoint.beat_time",
            });
        }
        if !self.sec_time.is_finite() {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "WarpMarkerPoint.sec_time",
            });
        }
        Ok(())
    }
}

/// Anonymized Broadcast Wave Format (`bext` chunk, EBU Tech 3285) summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BwfBextSummary {
    pub version: u16,
    pub origination_timestamp_utc: Option<i64>,
    pub time_reference_samples: u64,
    pub has_valid_temporal_coherence: bool,
    pub has_non_empty_umid: bool,
}

/// Provenance metadata of an audio sample clip referenced by an active track.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SampleProvenanceRecord {
    /// `BLAKE3` digest of the normalized relative sample path and/or content (never leaks filenames).
    pub sample_id_blake3: Blake3Hex,
    pub category: SampleCategory,
    pub original_file_size: Option<u64>,
    pub original_crc: Option<u32>,
    pub last_mod_date_unix: Option<i64>,
    pub duration_seconds: f64,
    pub warp_markers: Vec<WarpMarkerPoint>,
    pub track_index: u32,
    pub clip_start_beat: f64,
    pub clip_end_beat: f64,
    pub has_take_lanes: bool,
    pub bwf_bext: Option<BwfBextSummary>,
    pub preexisting_c2pa_generative: bool,
}

impl SampleProvenanceRecord {
    /// Validates all floating-point timing fields and warp markers.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        for (field, val) in [
            (
                "SampleProvenanceRecord.duration_seconds",
                self.duration_seconds,
            ),
            (
                "SampleProvenanceRecord.clip_start_beat",
                self.clip_start_beat,
            ),
            ("SampleProvenanceRecord.clip_end_beat", self.clip_end_beat),
        ] {
            if !val.is_finite() {
                return Err(ForensicTypeError::NonFiniteFloat { field });
            }
        }
        for wm in &self.warp_markers {
            wm.validate()?;
        }
        Ok(())
    }
}

/// Anonymized structural summary of a single DAW track (no track names).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnonymizedTrackSummary {
    pub track_index: u32,
    pub kind: TrackKind,
    pub speaker_enabled: bool,
    pub volume_linear: f64,
    pub routed_to_main_bus: bool,
    pub non_empty_clip_count: u32,
    pub active_clip_spans: Vec<ClipTimeSpan>,
    pub automation_envelope_count: u32,
    pub automation_point_count: u64,
    pub has_take_lanes: bool,
    pub take_lane_count: u32,
}

impl AnonymizedTrackSummary {
    /// Validates `volume_linear` and all active clip intervals.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        if !self.volume_linear.is_finite() {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "AnonymizedTrackSummary.volume_linear",
            });
        }
        for span in &self.active_clip_spans {
            span.validate()?;
        }
        Ok(())
    }
}

/// Single breakpoint on the host `Tempo` automation envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TempoPoint {
    pub beat: f64,
    pub bpm: f64,
}

impl TempoPoint {
    /// Validates that `beat` is finite and `bpm` is strictly positive and finite.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        if !self.beat.is_finite() {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "TempoPoint.beat",
            });
        }
        if !self.bpm.is_finite() {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "TempoPoint.bpm",
            });
        }
        if self.bpm <= 0.0 {
            return Err(ForensicTypeError::InvalidTempoMap {
                reason: "BPM must be strictly positive",
            });
        }
        Ok(())
    }
}

/// Complete tempo automation curve extracted from `MasterTrack` or `MainTrack`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TempoAutomationMap {
    pub initial_bpm: f64,
    /// Breakpoints sorted strictly in non-decreasing `beat` order.
    pub points: Vec<TempoPoint>,
}

impl TempoAutomationMap {
    /// Validates positive finite BPM values and non-decreasing beat ordering.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        if !self.initial_bpm.is_finite() {
            return Err(ForensicTypeError::NonFiniteFloat {
                field: "TempoAutomationMap.initial_bpm",
            });
        }
        if self.initial_bpm <= 0.0 {
            return Err(ForensicTypeError::InvalidTempoMap {
                reason: "initial_bpm must be strictly positive",
            });
        }
        let mut prev_beat: Option<f64> = None;
        for pt in &self.points {
            pt.validate()?;
            if let Some(prev) = prev_beat
                && pt.beat < prev
            {
                return Err(ForensicTypeError::InvalidTempoMap {
                    reason: "tempo points must be sorted by beat",
                });
            }
            prev_beat = Some(pt.beat);
        }
        Ok(())
    }
}

/// Minimal MIDI note event used ONLY in local RAM by `dsp-extractor` for energy projection.
/// Never serialized into `ForensicDigest` or transmitted outside the artist workstation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalMidiActivityEvent {
    pub track_index: u32,
    pub start_beat: f64,
    pub duration_beats: f64,
    pub midi_note: u8,
    pub velocity: f64,
    pub track_volume_linear: f64,
}

impl LocalMidiActivityEvent {
    /// Validates finite numeric fields.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        for (field, val) in [
            ("LocalMidiActivityEvent.start_beat", self.start_beat),
            ("LocalMidiActivityEvent.duration_beats", self.duration_beats),
            ("LocalMidiActivityEvent.velocity", self.velocity),
            (
                "LocalMidiActivityEvent.track_volume_linear",
                self.track_volume_linear,
            ),
        ] {
            if !val.is_finite() {
                return Err(ForensicTypeError::NonFiniteFloat { field });
            }
        }
        Ok(())
    }
}

/// Abstract host-agnostic representation of a DAW project (held strictly in local RAM).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedSession {
    pub schema_version: String,
    pub host_daw: HostDawKind,
    pub host_metadata: HostVersionInfo,
    pub project_tree_blake3: Blake3Hex,
    pub topology: TopologyIntegrityReport,
    pub backup_chronology: Vec<BackupDeltaSnapshot>,
    pub active_tracks: Vec<AnonymizedTrackSummary>,
    pub midi_biometrics: MidiBiometricsAggregate,
    pub active_plugins: Vec<ActivePluginSignature>,
    pub sample_provenances: Vec<SampleProvenanceRecord>,
    pub tempo_automation: TempoAutomationMap,
    pub local_midi_activity: Vec<LocalMidiActivityEvent>,
    /// Canonical UIDs observed in `Backup/*.als` or on auxiliary/muted MIDI tracks (zero paths/names).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub historical_and_aux_plugin_uids: Vec<String>,
}

impl NormalizedSession {
    /// Validates all nested numeric invariants, tempo curve ordering, and biometrics.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        for snap in &self.backup_chronology {
            if let Some(ratio) = snap.pointee_id_continuity_ratio
                && !ratio.is_finite()
            {
                return Err(ForensicTypeError::NonFiniteFloat {
                    field: "BackupDeltaSnapshot.pointee_id_continuity_ratio",
                });
            }
        }
        for track in &self.active_tracks {
            track.validate()?;
        }
        self.midi_biometrics.validate()?;
        for sample in &self.sample_provenances {
            sample.validate()?;
        }
        self.tempo_automation.validate()?;
        for ev in &self.local_midi_activity {
            ev.validate()?;
        }
        Ok(())
    }
}
