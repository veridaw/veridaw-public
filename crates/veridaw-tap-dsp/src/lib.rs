#![forbid(unsafe_code)]

//! Passive cross-DAW master-bus witness accumulator (`veridaw-tap-dsp`).
//!
//! Designed to wrap cleanly inside any VST3, AU, CLAP (`nih-plug`), or Max for Live external:
//! - Sample-accurate unity-gain audio passthrough (the caller keeps `out[i] = in[i]`).
//! - Bounded RAM accumulation with transport continuity tracking (`bpm`, `playhead_beats`).
//! - Atomic `.vdawtap` sidecar writer (`<= 16 KiB` JSON) offline-verified by `cli-auditor` and `wasm-verifier`.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use dsp_extractor::{DspExtractorError, build_tap_witness_from_pcm};
use forensic_types::MasterTapWitness;
use thiserror::Error;

/// Maximum buffered duration per render pass (`45 minutes` at `96 kHz`) to guard RAM.
pub const MAX_TAP_MONO_SAMPLES: usize = 96_000 * 60 * 45;

/// Errors emitted while writing a `.vdawtap` sidecar file to disk.
#[derive(Debug, Error)]
pub enum TapWriterError {
    /// Underlying contract validation error.
    #[error(transparent)]
    Contract(#[from] forensic_types::ForensicTypeError),
    /// Underlying witness validation or DSP failure.
    #[error(transparent)]
    Dsp(#[from] DspExtractorError),
    /// JSON serialization error.
    #[error("failed to serialize tap witness JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// Filesystem write error.
    #[error("I/O error writing tap witness: {0}")]
    Io(#[from] std::io::Error),
}

/// Passive DAW master-bus recorder collecting stereo blocks and transport timing into a `.vdawtap` witness.
#[derive(Debug, Clone)]
pub struct TapStreamRecorder {
    sample_rate_hz: u32,
    host_app: String,
    plugin_format: String,
    render_mode: String,
    mono_pcm: Vec<f64>,
    bpm_min: f64,
    bpm_max: f64,
    first_beat: Option<f64>,
    last_beat: Option<f64>,
    contiguous_blocks: u64,
    total_blocks: u64,
}

impl TapStreamRecorder {
    /// Creates a new passive master-bus witness recorder for one render or bounce pass.
    #[must_use]
    pub fn new(
        sample_rate_hz: u32,
        host_app: impl Into<String>,
        plugin_format: impl Into<String>,
        render_mode: impl Into<String>,
    ) -> Self {
        Self {
            sample_rate_hz,
            host_app: host_app.into(),
            plugin_format: plugin_format.into(),
            render_mode: render_mode.into(),
            mono_pcm: Vec::new(),
            bpm_min: f64::INFINITY,
            bpm_max: 0.0,
            first_beat: None,
            last_beat: None,
            contiguous_blocks: 0,
            total_blocks: 0,
        }
    }

    /// Feeds one stereo audio block (without altering host audio) and transport state (`bpm`, `playhead_beats`).
    pub fn push_stereo_block(
        &mut self,
        left: &[f32],
        right: &[f32],
        bpm: f64,
        playhead_beats: f64,
    ) {
        let frames = left.len().min(right.len());
        if frames == 0 || self.sample_rate_hz == 0 {
            return;
        }
        let remaining = MAX_TAP_MONO_SAMPLES.saturating_sub(self.mono_pcm.len());
        let to_push = frames.min(remaining);
        for i in 0..to_push {
            let l = f64::from(left[i]);
            let r = f64::from(right[i]);
            let m = if l.is_finite() && r.is_finite() {
                f64::midpoint(l, r)
            } else {
                0.0
            };
            self.mono_pcm.push(m);
        }

        if bpm.is_finite() && bpm > 0.0 {
            self.bpm_min = self.bpm_min.min(bpm);
            self.bpm_max = self.bpm_max.max(bpm);
        }

        if playhead_beats.is_finite() && playhead_beats >= 0.0 {
            self.total_blocks += 1;
            if let Some(prev) = self.last_beat {
                let effective_bpm = if bpm.is_finite() && bpm > 0.0 {
                    bpm
                } else {
                    120.0
                };
                #[allow(clippy::cast_precision_loss)]
                let expected_step_beats =
                    ((frames as f64) / f64::from(self.sample_rate_hz)) * (effective_bpm / 60.0);
                let delta = playhead_beats - prev;
                if delta >= -1e-4 && delta <= expected_step_beats * 4.0 + 0.25 {
                    self.contiguous_blocks += 1;
                }
            } else {
                self.first_beat = Some(playhead_beats);
                self.contiguous_blocks += 1;
            }
            self.last_beat = Some(playhead_beats);
        }
    }

    /// Finalizes accumulated PCM and transport metrics into a validated [`MasterTapWitness`].
    pub fn finalize_witness(
        &self,
        session_nonce_hex: &str,
    ) -> Result<MasterTapWitness, DspExtractorError> {
        let bpm_min = if self.bpm_min.is_finite() {
            self.bpm_min
        } else {
            120.0
        };
        let bpm_max = if self.bpm_max >= bpm_min {
            self.bpm_max
        } else {
            bpm_min
        };
        let beat_span = match (self.first_beat, self.last_beat) {
            (Some(a), Some(b)) if b >= a => b - a,
            _ => {
                #[allow(clippy::cast_precision_loss)]
                let dur = (self.mono_pcm.len() as f64) / f64::from(self.sample_rate_hz.max(1));
                dur * (bpm_min / 60.0)
            }
        };
        #[allow(clippy::cast_precision_loss)]
        let continuity = if self.total_blocks == 0 {
            1.0
        } else {
            ((self.contiguous_blocks as f64) / (self.total_blocks as f64)).clamp(0.0, 1.0)
        };

        build_tap_witness_from_pcm(
            &self.mono_pcm,
            self.sample_rate_hz,
            &self.host_app,
            &self.plugin_format,
            &self.render_mode,
            bpm_min,
            bpm_max,
            beat_span,
            continuity,
            session_nonce_hex,
        )
    }
}

/// Atomically writes a validated [`MasterTapWitness`] sidecar JSON file (`.tmp` + `sync_all` + `rename`).
pub fn write_witness_atomic(path: &Path, witness: &MasterTapWitness) -> Result<(), TapWriterError> {
    witness.validate()?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec_pretty(witness)?;
    let tmp_name = format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("veridaw_tap")
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&json)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dsp_extractor::verify_master_against_tap_witness;
    use std::f64::consts::PI;

    #[test]
    fn streaming_recorder_produces_compact_witness_verified_against_44k1_master() {
        let rate = 48_000_u32;
        let dur_sec = 20.0_f64;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let total = (f64::from(rate) * dur_sec) as usize;
        let block_size = 512_usize;
        let bpm = 128.0_f64;

        let mut rec = TapStreamRecorder::new(rate, "Ableton Live", "VST3", "offline_bounce");
        let mut pos = 0_usize;
        while pos < total {
            let end = (pos + block_size).min(total);
            let mut left = Vec::with_capacity(end - pos);
            let mut right = Vec::with_capacity(end - pos);
            for i in pos..end {
                #[allow(clippy::cast_precision_loss)]
                let t = (i as f64) / f64::from(rate);
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let env = if ((t * 2.0) as u64).is_multiple_of(3) {
                    0.9
                } else {
                    0.2
                };
                #[allow(clippy::cast_possible_truncation)]
                let s = (env
                    * (0.5 * (2.0 * PI * 80.0 * t).sin()
                        + 0.35 * (2.0 * PI * 750.0 * t).sin()
                        + 0.15 * (2.0 * PI * 6800.0 * t).sin())) as f32;
                left.push(s);
                right.push(s);
            }
            #[allow(clippy::cast_precision_loss)]
            let beat = ((pos as f64) / f64::from(rate)) * (bpm / 60.0);
            rec.push_stereo_block(&left, &right, bpm, beat);
            pos = end;
        }

        let witness = rec
            .finalize_witness(&"ef".repeat(32))
            .expect("finalize witness");
        assert!(witness.daw_playhead_continuity_ratio >= 0.99);
        assert!(serde_json::to_vec(&witness).expect("json").len() < 8 * 1024);

        let out_path =
            std::env::temp_dir().join(format!("veridaw_tap_test_{}.vdawtap", std::process::id()));
        write_witness_atomic(&out_path, &witness).expect("atomic write");
        let loaded: MasterTapWitness =
            serde_json::from_slice(&fs::read(&out_path).expect("read back")).expect("parse");
        let _ = fs::remove_file(&out_path);
        loaded.validate().expect("loaded valid");

        // Verify against 44.1 kHz limited master copy
        let rate_44 = 44_100_u32;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let total_44 = (f64::from(rate_44) * dur_sec) as usize;
        let mut master_44 = Vec::with_capacity(total_44);
        for i in 0..total_44 {
            #[allow(clippy::cast_precision_loss)]
            let t = (i as f64) / f64::from(rate_44);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let env = if ((t * 2.0) as u64).is_multiple_of(3) {
                0.9
            } else {
                0.2
            };
            let s = env
                * (0.5 * (2.0 * PI * 80.0 * t).sin()
                    + 0.35 * (2.0 * PI * 750.0 * t).sin()
                    + 0.15 * (2.0 * PI * 6800.0 * t).sin());
            master_44.push((s * 3.0).tanh() * 0.9);
        }
        let (r_tap, _) =
            verify_master_against_tap_witness(&master_44, rate_44, &loaded).expect("verify tap");
        assert!(r_tap >= 0.92, "expected r_tap >= 0.92, got {r_tap}");
    }
}
