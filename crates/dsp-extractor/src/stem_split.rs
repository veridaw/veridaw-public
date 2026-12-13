use forensic_types::{StemSplitForensics, TempoAutomationMap};

use crate::correlation::{
    ArrangementAudioClip, CORRELATION_GRID_STEP_SECONDS, project_single_clip_to_timeline,
};
use crate::error::DspExtractorError;

/// Evaluates whether Arrangement audio clips look like linearly stem-split layers of the Master
/// (near-zero non-linear bus residual combined with elevated inter-stem envelope bleed).
pub fn analyze_stem_split_forensics(
    master_mono: &[f64],
    master_sample_rate_hz: u32,
    tempo_map: &TempoAutomationMap,
    audio_clips: &[ArrangementAudioClip<'_>],
    optimal_lag_seconds: f64,
) -> Result<Option<StemSplitForensics>, DspExtractorError> {
    tempo_map.validate()?;
    if master_mono.is_empty() || master_sample_rate_hz == 0 {
        return Err(DspExtractorError::EmptyAudio);
    }

    let active_clips: Vec<&ArrangementAudioClip<'_>> = audio_clips
        .iter()
        .filter(|c| {
            !c.mono_samples.is_empty()
                && c.sample_rate_hz > 0
                && c.track_gain_linear > 0.0
                && c.end_beat > c.start_beat
        })
        .collect();
    if active_clips.len() < 2 {
        return Ok(None);
    }

    let rate = f64::from(master_sample_rate_hz);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bin_frames = ((CORRELATION_GRID_STEP_SECONDS * rate).round() as usize).max(1);
    let total_samples = master_mono.len();

    let mut stem_sum = vec![0.0_f64; total_samples];
    let mut single_buf = vec![0.0_f64; total_samples];
    let mut stem_grids: Vec<Vec<f64>> = Vec::with_capacity(active_clips.len());

    for clip in &active_clips {
        single_buf.fill(0.0);
        project_single_clip_to_timeline(&mut single_buf, rate, tempo_map, clip)?;
        for (sum_slot, &val) in stem_sum.iter_mut().zip(single_buf.iter()) {
            *sum_slot += val;
        }
        stem_grids.push(compute_rms_grid(&single_buf, bin_frames));
    }

    let linear_sum_residual_db =
        compute_aligned_linear_residual_db(master_mono, &stem_sum, rate, optimal_lag_seconds);
    let mean_cross_stem_bleed = compute_mean_pairwise_abs_corr(&stem_grids);

    let linear_component = ((-linear_sum_residual_db - 18.0) / 14.0).clamp(0.0, 1.0);
    let bleed_component = ((mean_cross_stem_bleed - 0.35) / 0.40).clamp(0.0, 1.0);
    let suspicion = (0.55 * linear_component + 0.45 * bleed_component).clamp(0.0, 1.0);

    let forensics = StemSplitForensics {
        stem_count_evaluated: u32::try_from(active_clips.len()).unwrap_or(u32::MAX),
        linear_sum_residual_db,
        mean_cross_stem_bleed,
        stem_split_suspicion_score: suspicion,
    };
    forensics.validate()?;
    Ok(Some(forensics))
}

fn compute_rms_grid(samples: &[f64], bin_frames: usize) -> Vec<f64> {
    let mut grid = Vec::with_capacity(samples.len().div_ceil(bin_frames));
    for chunk in samples.chunks(bin_frames) {
        #[allow(clippy::cast_precision_loss)]
        let len_f = chunk.len() as f64;
        let rms = (chunk.iter().map(|&s| s * s).sum::<f64>() / len_f).sqrt();
        grid.push(rms);
    }
    grid
}

fn compute_aligned_linear_residual_db(
    master_mono: &[f64],
    stem_sum: &[f64],
    sample_rate_hz: f64,
    optimal_lag_seconds: f64,
) -> f64 {
    #[allow(clippy::cast_possible_truncation)]
    let lag_samples = (optimal_lag_seconds * sample_rate_hz).round() as isize;
    let (m_start, s_start) = if lag_samples >= 0 {
        #[allow(clippy::cast_sign_loss)]
        (lag_samples as usize, 0_usize)
    } else {
        #[allow(clippy::cast_sign_loss)]
        (0_usize, (-lag_samples) as usize)
    };
    if m_start >= master_mono.len() || s_start >= stem_sum.len() {
        return 0.0;
    }
    let overlap = (master_mono.len() - m_start).min(stem_sum.len() - s_start);
    if overlap < 64 {
        return 0.0;
    }

    let m_slice = &master_mono[m_start..m_start + overlap];
    let s_slice = &stem_sum[s_start..s_start + overlap];

    let mut cross_dot = 0.0_f64;
    let mut stem_energy = 0.0_f64;
    let mut energy_m = 0.0_f64;
    for (&m, &s) in m_slice.iter().zip(s_slice.iter()) {
        cross_dot += m * s;
        stem_energy += s * s;
        energy_m += m * m;
    }
    if energy_m <= 1e-18 || stem_energy <= 1e-18 {
        return 0.0;
    }
    let alpha = cross_dot / stem_energy;
    let mut err_sq = 0.0_f64;
    for (&m, &s) in m_slice.iter().zip(s_slice.iter()) {
        let diff = m - alpha * s;
        err_sq += diff * diff;
    }
    10.0 * ((err_sq + 1e-18) / (energy_m + 1e-18)).log10()
}

fn compute_mean_pairwise_abs_corr(grids: &[Vec<f64>]) -> f64 {
    let mut sum_corr = 0.0_f64;
    let mut pair_count = 0_u64;
    for i in 0..grids.len() {
        for j in (i + 1)..grids.len() {
            if let Some(c) = abs_pearson(&grids[i], &grids[j]) {
                sum_corr += c;
                pair_count += 1;
            }
        }
    }
    if pair_count == 0 {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        {
            sum_corr / (pair_count as f64)
        }
    }
}

fn abs_pearson(a: &[f64], b: &[f64]) -> Option<f64> {
    let len = a.len().min(b.len());
    if len < 4 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let n = len as f64;
    let mean_a = a[..len].iter().sum::<f64>() / n;
    let mean_b = b[..len].iter().sum::<f64>() / n;
    let mut num = 0.0_f64;
    let mut ss_a = 0.0_f64;
    let mut ss_b = 0.0_f64;
    for (&va, &vb) in a[..len].iter().zip(b[..len].iter()) {
        let da = va - mean_a;
        let db = vb - mean_b;
        num += da * db;
        ss_a += da * da;
        ss_b += db * db;
    }
    let denom = (ss_a * ss_b).sqrt();
    if denom <= 1e-18 {
        None
    } else {
        Some((num / denom).abs().clamp(0.0, 1.0))
    }
}
