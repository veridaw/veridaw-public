#![forbid(unsafe_code)]

//! `VeriDAW` pure-Rust offline DSP extractor (`dsp-extractor`, Crate P3).
//!
//! Responsibilities:
//! - Decode lossless PCM containers (`WAV`, `FLAC`, `AIFF`) in pure Rust and compute metadata-invariant
//!   `pcm_audio_blake3` digests over decoded canonical PCM frames.
//! - Parse EBU Tech 3285 `BWF` `bext` chunks.
//! - Probe audio containers offline for pre-existing `C2PA` manifests (`trainedAlgorithmicMedia`,
//!   `compositeSynthetic`, etc.).
//! - Extract the irreversible 32-scalar [`forensic_types::LatentSpectralTelemetry`] vector.
//! - Compute zero-phase 4th-order Butterworth multi-band acoustic correlations between rendered Master
//!   audio and Ableton Live Arrangement stems/MIDI activity (`R_global`).

pub mod butterworth;
pub mod bwf_bext;
pub mod c2pa_probe;
pub mod correlation;
pub mod decoder;
pub mod error;
pub mod perceptual_fp;
pub mod stem_split;
#[cfg(test)]
mod synthetic_signals;
pub mod tap_witness;
pub mod tempo_map;
pub mod welch_telemetry;

pub use butterworth::{BiquadCoeffs, zero_phase_butterworth_bandpass};
pub use bwf_bext::parse_bwf_bext;
pub use c2pa_probe::{C2paProbeReport, probe_c2pa_stream};
pub use correlation::{
    ArrangementAudioClip, CORRELATION_GRID_STEP_SECONDS, DualCorrelationResult,
    MAX_LAG_SEARCH_SECONDS, compute_master_arrangement_correlation,
    compute_master_arrangement_correlation_with_master_automation,
    compute_master_arrangement_correlations_dual,
    compute_master_arrangement_log_rms_correlation_with_master_automation,
    compute_midi_onset_master_correlation, eval_automation_envelope,
};
pub use decoder::{
    AudioContainerHint, DecodedPcm, MAX_AUDIO_CONTAINER_BYTES, compute_pcm_audio_blake3_only,
    decode_audio_bytes,
};
pub use error::DspExtractorError;
pub use perceptual_fp::{
    PERCEPTUAL_FP_ALGORITHM, PERCEPTUAL_FP_HOP_MS, compare_perceptual_fingerprints,
    compute_perceptual_fingerprint,
};
pub use stem_split::analyze_stem_split_forensics;
pub use tap_witness::{
    TAP_WINDOW_SECONDS, build_tap_witness_from_pcm, verify_master_against_tap_witness,
};
pub use tempo_map::{beats_to_seconds, seconds_to_beats, warp_beat_to_seconds};
pub use welch_telemetry::{
    LONG_SAMPLE_THRESHOLD_SECONDS, WELCH_HOP_SIZE, WELCH_WINDOW_SIZE,
    compute_latent_spectral_telemetry, inspect_long_sample,
};
