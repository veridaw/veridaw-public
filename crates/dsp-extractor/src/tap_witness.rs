//! Zero-click passive `VeriDAW Tap` witness extraction and offline master correlation.

use forensic_types::{BandCorrelations, Blake3Hex, MasterTapWitness, TAP_WITNESS_SCHEMA_VERSION};

use crate::correlation::{
    BAND_HIGH_HZ, BAND_LOW_HZ, BAND_MID_HZ, compute_band_rms_grid,
    search_best_lag_correlation_with_step, to_log_rms_grid,
};
use crate::error::DspExtractorError;

/// Default window length (`4.0 s`) for macro `window_rms_db` and quantized PCM root hashing.
pub const TAP_WINDOW_SECONDS: f64 = 4.0;

fn round_2dp(v: f64) -> f64 {
    let r = (v * 100.0).round() / 100.0;
    if r == 0.0 { 0.0 } else { r }
}

fn choose_adaptive_hop_seconds(duration_sec: f64) -> f64 {
    if duration_sec < 120.0 {
        0.25
    } else if duration_sec < 260.0 {
        0.5
    } else {
        1.0
    }
}

fn resolve_witness_hop_seconds(duration_sec: f64, bins: usize) -> f64 {
    if bins == 0 || duration_sec <= 0.0 {
        return 0.5;
    }
    #[allow(clippy::cast_precision_loss)]
    let raw = duration_sec / (bins as f64);
    for candidate in [0.25_f64, 0.5_f64, 1.0_f64] {
        if (raw - candidate).abs() <= candidate * 0.25 {
            return candidate;
        }
    }
    raw.clamp(0.1, 2.0)
}

fn compute_window_metrics(mono: &[f64], rate_hz: f64) -> (Vec<f64>, Blake3Hex) {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let win_frames = ((TAP_WINDOW_SECONDS * rate_hz).round() as usize).max(1);
    let mut rms_db = Vec::new();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"VERIDAW-TAP-QPCM-V1\0");
    for chunk in mono.chunks(win_frames) {
        #[allow(clippy::cast_precision_loss)]
        let len_f = chunk.len() as f64;
        let rms = (chunk.iter().map(|&s| s * s).sum::<f64>() / len_f).sqrt();
        let db = round_2dp(20.0 * rms.max(1e-4).log10());
        rms_db.push(db);
        #[allow(clippy::cast_possible_truncation)]
        let centi_db = (db * 100.0).round() as i32;
        hasher.update(&centi_db.to_le_bytes());
    }
    (rms_db, Blake3Hex::from_bytes(*hasher.finalize().as_bytes()))
}

/// Builds a compact, validated [`MasterTapWitness`] (`veridaw.tap.v0.1`) from a DAW master-bus pass.
#[allow(clippy::too_many_arguments)]
pub fn build_tap_witness_from_pcm(
    mono: &[f64],
    sample_rate_hz: u32,
    host_app: &str,
    plugin_format: &str,
    render_mode: &str,
    bpm_min: f64,
    bpm_max: f64,
    beat_span_total: f64,
    playhead_continuity: f64,
    session_nonce_hex: &str,
) -> Result<MasterTapWitness, DspExtractorError> {
    if mono.is_empty() || sample_rate_hz == 0 {
        return Err(DspExtractorError::EmptyAudio);
    }
    if mono.iter().any(|s| !s.is_finite()) {
        return Err(DspExtractorError::NonFiniteSample);
    }

    let rate = f64::from(sample_rate_hz);
    #[allow(clippy::cast_precision_loss)]
    let duration_sec = (mono.len() as f64) / rate;
    let hop_sec = choose_adaptive_hop_seconds(duration_sec);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bin_frames = ((hop_sec * rate).round() as usize).max(1);

    let b1 = to_log_rms_grid(&compute_band_rms_grid(mono, rate, BAND_LOW_HZ, bin_frames))
        .into_iter()
        .map(round_2dp)
        .collect();
    let b2 = to_log_rms_grid(&compute_band_rms_grid(mono, rate, BAND_MID_HZ, bin_frames))
        .into_iter()
        .map(round_2dp)
        .collect();
    let b3 = to_log_rms_grid(&compute_band_rms_grid(mono, rate, BAND_HIGH_HZ, bin_frames))
        .into_iter()
        .map(round_2dp)
        .collect();

    let (window_rms_db, quantized_pcm_root_blake3) = compute_window_metrics(mono, rate);

    let mut witness = MasterTapWitness {
        schema_version: TAP_WITNESS_SCHEMA_VERSION.to_owned(),
        host_app: host_app.to_owned(),
        plugin_format: plugin_format.to_owned(),
        session_nonce_hex: session_nonce_hex.to_owned(),
        sample_rate_hz,
        duration_sec,
        render_mode: render_mode.to_owned(),
        bpm_min,
        bpm_max,
        beat_span_total,
        daw_playhead_continuity_ratio: playhead_continuity,
        window_sec: TAP_WINDOW_SECONDS,
        quantized_pcm_root_blake3,
        window_rms_db,
        band1_log_rms: b1,
        band2_log_rms: b2,
        band3_log_rms: b3,
        envelope_digest_blake3: Blake3Hex::from_bytes([0u8; 32]),
    };
    witness.envelope_digest_blake3 = witness.compute_envelope_digest_blake3()?;
    witness.validate()?;
    Ok(witness)
}

/// Verifies a decoded master PCM buffer against a [`MasterTapWitness`] across sample rates & mastering limiting.
pub fn verify_master_against_tap_witness(
    master_mono: &[f64],
    master_sample_rate_hz: u32,
    witness: &MasterTapWitness,
) -> Result<(f64, BandCorrelations), DspExtractorError> {
    witness.validate()?;
    if master_mono.is_empty() || master_sample_rate_hz == 0 {
        return Err(DspExtractorError::EmptyAudio);
    }
    if master_mono.iter().any(|s| !s.is_finite()) {
        return Err(DspExtractorError::NonFiniteSample);
    }

    let rate = f64::from(master_sample_rate_hz);
    let hop_sec = resolve_witness_hop_seconds(witness.duration_sec, witness.band1_log_rms.len());
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bin_frames = ((hop_sec * rate).round() as usize).max(1);

    let m1 = to_log_rms_grid(&compute_band_rms_grid(
        master_mono,
        rate,
        BAND_LOW_HZ,
        bin_frames,
    ));
    let m2 = to_log_rms_grid(&compute_band_rms_grid(
        master_mono,
        rate,
        BAND_MID_HZ,
        bin_frames,
    ));
    let m3 = to_log_rms_grid(&compute_band_rms_grid(
        master_mono,
        rate,
        BAND_HIGH_HZ,
        bin_frames,
    ));

    Ok(search_best_lag_correlation_with_step(
        (&m1, &m2, &m3),
        (
            &witness.band1_log_rms,
            &witness.band2_log_rms,
            &witness.band3_log_rms,
        ),
        0.0,
        hop_sec,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    fn render_multi_band_mix(
        sample_rate_hz: u32,
        duration_sec: f64,
        brickwall_limit: bool,
    ) -> Vec<f64> {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let total = (f64::from(sample_rate_hz) * duration_sec) as usize;
        let rate_f = f64::from(sample_rate_hz);
        let mut out = Vec::with_capacity(total);
        for i in 0..total {
            #[allow(clippy::cast_precision_loss)]
            let t = (i as f64) / rate_f;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let bar_env = if ((t * 2.0) as u64).is_multiple_of(3) {
                0.85
            } else {
                0.22
            };
            let drop_env = if (t % 8.0) < 4.5 { 1.0 } else { 0.3 };
            let raw = bar_env
                * drop_env
                * (0.45 * (2.0 * PI * 75.0 * t).sin()
                    + 0.35 * (2.0 * PI * 680.0 * t).sin()
                    + 0.20 * (2.0 * PI * 7200.0 * t).sin());
            let shaped = if brickwall_limit {
                (raw * 3.5).tanh() * 0.89
            } else {
                raw
            };
            out.push(shaped);
        }
        out
    }

    #[test]
    fn tap_witness_survives_48k_to_44k1_and_brickwall_limiting_and_rejects_swapped_audio() {
        let tap_pcm_48k = render_multi_band_mix(48_000, 24.0, false);
        let master_44k1_limited = render_multi_band_mix(44_100, 24.0, true);

        let witness = build_tap_witness_from_pcm(
            &tap_pcm_48k,
            48_000,
            "Ableton Live",
            "VST3",
            "offline_bounce",
            126.0,
            126.0,
            50.4,
            1.0,
            &"ab".repeat(32),
        )
        .expect("build tap witness");
        assert!(serde_json::to_vec(&witness).expect("json").len() <= 8 * 1024);

        let (r_ok, bands_ok) =
            verify_master_against_tap_witness(&master_44k1_limited, 44_100, &witness)
                .expect("verify ok");
        assert!(r_ok >= 0.90, "expected tap r_global >= 0.90, got {r_ok}");
        assert!(bands_ok.band1_low_20_150hz >= 0.80);
        assert!(bands_ok.band2_mid_150_4000hz >= 0.85);
        assert!(bands_ok.band3_high_4000_16000hz >= 0.80);

        // Unrelated macro structure (silence vs active swapped sections far apart)
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let swapped_len = 48_000 * 48;
        let tap_long_48k = {
            let mut v = render_multi_band_mix(48_000, 12.0, false);
            v.resize(swapped_len, 0.0);
            v
        };
        let witness_long = build_tap_witness_from_pcm(
            &tap_long_48k,
            48_000,
            "Ableton Live",
            "AU",
            "offline_bounce",
            120.0,
            120.0,
            96.0,
            1.0,
            &"cd".repeat(32),
        )
        .expect("witness long");
        let swapped_48k = {
            let mut v = vec![0.0_f64; 48_000 * 34];
            v.extend(render_multi_band_mix(48_000, 14.0, true));
            v
        };
        let (r_bad, _) = verify_master_against_tap_witness(&swapped_48k, 48_000, &witness_long)
            .expect("verify swapped");
        assert!(
            r_bad < 0.25,
            "expected swapped tap r_global < 0.25, got {r_bad}"
        );
    }
}
