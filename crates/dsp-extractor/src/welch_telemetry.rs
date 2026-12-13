use std::f64::consts::PI;

use forensic_types::{Blake3Hex, LatentSpectralTelemetry, LongSampleSpectralEntry, SampleCategory};
use realfft::RealFftPlanner;
use rustfft::num_complex::Complex64;

use crate::c2pa_probe::probe_c2pa_stream;
use crate::decoder::{AudioContainerHint, DecodedPcm, decode_audio_bytes};
use crate::error::DspExtractorError;

/// Welch STFT window length in frames (`4096` samples).
pub const WELCH_WINDOW_SIZE: usize = 4096;

/// Welch STFT hop size in frames (`2048` samples, 50% overlap).
pub const WELCH_HOP_SIZE: usize = 2048;

/// Duration threshold above which imported/recorded samples receive latent spectral & `C2PA` audit.
pub const LONG_SAMPLE_THRESHOLD_SECONDS: f64 = 8.0;

const FLATNESS_BANDS_HZ: [(f64, f64); 6] = [
    (20.0, 150.0),
    (150.0, 1000.0),
    (1000.0, 4000.0),
    (4000.0, 10000.0),
    (10000.0, 16000.0),
    (16000.0, 22000.0),
];

const MICRO_HOLE_THRESHOLD_DB: f64 = 18.0;
const EPS: f64 = 1e-24;
const NOISE_FLOOR_MIN_AMP: f64 = 0.000_316_227_766; // -70 dBFS
const NOISE_FLOOR_MAX_AMP: f64 = 0.005_623_413_252; // -45 dBFS

#[derive(Debug, Clone)]
struct FrameSpectra {
    sample_rate_hz: f64,
    num_bins: usize,
    frame_psd: Vec<Vec<f64>>,
    mean_psd: Vec<f64>,
    frame_rms: Vec<f64>,
}

/// Computes the 32 irreversible scalar metrics of [`LatentSpectralTelemetry`] from decoded `PCM`.
pub fn compute_latent_spectral_telemetry(
    decoded: &DecodedPcm,
) -> Result<LatentSpectralTelemetry, DspExtractorError> {
    let mono = decoded.mono_samples();
    if mono.len() < WELCH_WINDOW_SIZE {
        return Err(DspExtractorError::InsufficientSignal {
            frames: mono.len(),
            required: WELCH_WINDOW_SIZE,
        });
    }

    let rate = f64::from(decoded.format.sample_rate_hz);
    let hann = build_hann_window(WELCH_WINDOW_SIZE);
    let mut planner = RealFftPlanner::<f64>::new();

    let (left, right) = decoded.stereo_channels();
    let left_fft = compute_stft_complex(&left, rate, &hann, &mut planner);
    let right_fft = if decoded.format.channels >= 2 {
        Some(compute_stft_complex(&right, rate, &hann, &mut planner))
    } else {
        None
    };

    let mono_spectra = build_frame_spectra(&mono, rate, &hann, &mut planner);

    let slope_14k = estimate_slope_db_per_khz(&mono_spectra.mean_psd, rate, 14_000.0);
    let slope_16k = estimate_slope_db_per_khz(&mono_spectra.mean_psd, rate, 16_000.0);
    let slope_18k = estimate_slope_db_per_khz(&mono_spectra.mean_psd, rate, 18_000.0);
    let slope_20k = estimate_slope_db_per_khz(&mono_spectra.mean_psd, rate, 20_000.0);
    let slope_22k = estimate_slope_db_per_khz(&mono_spectra.mean_psd, rate, 22_000.0);

    let (flatness_mean_bands, flatness_var_bands) = compute_band_flatness_stats(&mono_spectra);
    let (phase_q25, phase_q50, phase_q75) = match &right_fft {
        Some(right_c) => compute_phase_coherence_quartiles(&left_fft, right_c, rate),
        None => (1.0, 1.0, 1.0),
    };

    let (nf_entropy, nf_kurtosis, nf_ratio_low, nf_ratio_high) =
        compute_noise_floor_metrics(&mono, &mono_spectra);
    let (mh_low_mid, mh_high_mid, mh_air, mh_mean_depth) =
        compute_micro_hole_metrics(&mono_spectra);

    let max_drop_16k = compute_brickwall_drop_db(&mono_spectra.mean_psd, rate, 16_000.0);
    let max_drop_22k05 = compute_brickwall_drop_db(&mono_spectra.mean_psd, rate, 22_050.0);
    let hf_to_mid_db = compute_hf_to_mid_ratio_db(&mono_spectra.mean_psd, rate);
    let flux_skewness = compute_transient_flux_skewness(&mono_spectra.frame_psd);

    let telemetry = LatentSpectralTelemetry {
        slope_db_per_khz_14k: to_finite_f32(slope_14k),
        slope_db_per_khz_16k: to_finite_f32(slope_16k),
        slope_db_per_khz_18k: to_finite_f32(slope_18k),
        slope_db_per_khz_20k: to_finite_f32(slope_20k),
        slope_db_per_khz_22k: to_finite_f32(slope_22k),
        flatness_mean_bands,
        flatness_var_bands,
        phase_coherence_q25: to_finite_f32(phase_q25),
        phase_coherence_q50: to_finite_f32(phase_q50),
        phase_coherence_q75: to_finite_f32(phase_q75),
        noise_floor_shannon_entropy: to_finite_f32(nf_entropy),
        noise_floor_kurtosis: to_finite_f32(nf_kurtosis),
        noise_floor_energy_ratio_low: to_finite_f32(nf_ratio_low),
        noise_floor_energy_ratio_high: to_finite_f32(nf_ratio_high),
        micro_hole_density_low_mid: to_finite_f32(mh_low_mid),
        micro_hole_density_high_mid: to_finite_f32(mh_high_mid),
        micro_hole_density_air: to_finite_f32(mh_air),
        micro_hole_mean_depth_db: to_finite_f32(mh_mean_depth),
        max_drop_db_500hz_around_16k: to_finite_f32(max_drop_16k),
        max_drop_db_500hz_around_22k05: to_finite_f32(max_drop_22k05),
        hf_to_mid_energy_ratio_db: to_finite_f32(hf_to_mid_db),
        transient_spectral_flux_skewness: to_finite_f32(flux_skewness),
    };
    telemetry.validate()?;
    Ok(telemetry)
}

/// Decodes a referenced project sample; if duration exceeds 8 seconds, runs offline `C2PA` inspection
/// and [`compute_latent_spectral_telemetry`], returning `Ok(None)` for shorter one-shots.
pub fn inspect_long_sample(
    bytes: &[u8],
    container_hint: AudioContainerHint,
    sample_id_blake3: Blake3Hex,
    category: SampleCategory,
) -> Result<Option<LongSampleSpectralEntry>, DspExtractorError> {
    let decoded = decode_audio_bytes(bytes, container_hint)?;
    if decoded.format.duration_seconds <= LONG_SAMPLE_THRESHOLD_SECONDS {
        return Ok(None);
    }

    let c2pa_report = probe_c2pa_stream(bytes, container_hint)?;
    let telemetry = compute_latent_spectral_telemetry(&decoded)?;
    Ok(Some(LongSampleSpectralEntry {
        sample_id_blake3,
        category,
        duration_seconds: decoded.format.duration_seconds,
        preexisting_c2pa_generative: c2pa_report.generative_ai_detected,
        telemetry,
    }))
}

fn build_hann_window(size: usize) -> Vec<f64> {
    #[allow(clippy::cast_precision_loss)]
    let denom = size as f64;
    (0..size)
        .map(|i| {
            #[allow(clippy::cast_precision_loss)]
            let n = i as f64;
            0.5 * (1.0 - (2.0 * PI * n / denom).cos())
        })
        .collect()
}

fn compute_stft_complex(
    signal: &[f64],
    _sample_rate_hz: f64,
    hann: &[f64],
    planner: &mut RealFftPlanner<f64>,
) -> Vec<Vec<Complex64>> {
    let n = hann.len();
    let r2c = planner.plan_fft_forward(n);
    let mut in_buf = r2c.make_input_vec();
    let mut out_buf = r2c.make_output_vec();
    let mut scratch = r2c.make_scratch_vec();

    let frame_count = if signal.len() >= n {
        1 + (signal.len() - n) / WELCH_HOP_SIZE
    } else {
        0
    };

    let mut frames = Vec::with_capacity(frame_count);
    for frame_idx in 0..frame_count {
        let start = frame_idx * WELCH_HOP_SIZE;
        for i in 0..n {
            in_buf[i] = signal[start + i] * hann[i];
        }
        r2c.process_with_scratch(&mut in_buf, &mut out_buf, &mut scratch)
            .ok();
        frames.push(out_buf.clone());
    }
    frames
}

fn build_frame_spectra(
    mono: &[f64],
    sample_rate_hz: f64,
    hann: &[f64],
    planner: &mut RealFftPlanner<f64>,
) -> FrameSpectra {
    let complex_frames = compute_stft_complex(mono, sample_rate_hz, hann, planner);
    let n = hann.len();
    let num_bins = n / 2 + 1;
    let win_power: f64 = hann.iter().map(|w| w * w).sum::<f64>() * sample_rate_hz;
    let inv_norm = if win_power > 0.0 {
        1.0 / win_power
    } else {
        1.0
    };

    let mut frame_psd = Vec::with_capacity(complex_frames.len());
    let mut mean_psd = vec![0.0_f64; num_bins];
    let mut frame_rms = Vec::with_capacity(complex_frames.len());

    for (frame_idx, cframe) in complex_frames.iter().enumerate() {
        let mut psd_row = Vec::with_capacity(num_bins);
        for (bin, c) in cframe.iter().enumerate() {
            let scale = if bin == 0 || bin + 1 == num_bins {
                1.0
            } else {
                2.0
            };
            let p = c.norm_sqr() * scale * inv_norm;
            mean_psd[bin] += p;
            psd_row.push(p);
        }
        frame_psd.push(psd_row);

        let start = frame_idx * WELCH_HOP_SIZE;
        let slice = &mono[start..start + n];
        #[allow(clippy::cast_precision_loss)]
        let rms = (slice.iter().map(|s| s * s).sum::<f64>() / (n as f64)).sqrt();
        frame_rms.push(rms);
    }

    if !frame_psd.is_empty() {
        #[allow(clippy::cast_precision_loss)]
        let inv_frames = 1.0 / (frame_psd.len() as f64);
        for val in &mut mean_psd {
            *val *= inv_frames;
        }
    }

    FrameSpectra {
        sample_rate_hz,
        num_bins,
        frame_psd,
        mean_psd,
        frame_rms,
    }
}

fn bin_freq_hz(bin: usize, sample_rate_hz: f64) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let k = bin as f64;
    #[allow(clippy::cast_precision_loss)]
    let n = WELCH_WINDOW_SIZE as f64;
    k * sample_rate_hz / n
}

fn freq_to_bin_range(
    low_hz: f64,
    high_hz: f64,
    sample_rate_hz: f64,
    num_bins: usize,
) -> (usize, usize) {
    #[allow(clippy::cast_precision_loss)]
    let n = WELCH_WINDOW_SIZE as f64;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let start = ((low_hz * n / sample_rate_hz).ceil().max(1.0) as usize).min(num_bins);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let end_incl =
        ((high_hz * n / sample_rate_hz).floor().max(0.0) as usize).min(num_bins.saturating_sub(1));
    if start > end_incl {
        (start, start)
    } else {
        (start, end_incl + 1)
    }
}

fn estimate_slope_db_per_khz(mean_psd: &[f64], sample_rate_hz: f64, center_hz: f64) -> f64 {
    let nyquist = sample_rate_hz * 0.5;
    if center_hz >= nyquist - 400.0 {
        return 0.0;
    }
    let low_hz = (center_hz - 1000.0).max(100.0);
    let high_hz = (center_hz + 1000.0).min(nyquist - 100.0);
    let (start, end) = freq_to_bin_range(low_hz, high_hz, sample_rate_hz, mean_psd.len());
    if end.saturating_sub(start) < 2 {
        return 0.0;
    }

    let mut xs = Vec::with_capacity(end - start);
    let mut ys = Vec::with_capacity(end - start);
    for (offset, &psd) in mean_psd[start..end].iter().enumerate() {
        let bin = start + offset;
        xs.push(bin_freq_hz(bin, sample_rate_hz) * 0.001);
        ys.push(10.0 * psd.max(EPS).log10());
    }

    linear_regression_slope(&xs, &ys)
}

fn linear_regression_slope(xs: &[f64], ys: &[f64]) -> f64 {
    if xs.len() < 2 || xs.len() != ys.len() {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss)]
    let count = xs.len() as f64;
    let mean_x = xs.iter().sum::<f64>() / count;
    let mean_y = ys.iter().sum::<f64>() / count;

    let mut num = 0.0;
    let mut den = 0.0;
    for (&x, &y) in xs.iter().zip(ys.iter()) {
        let dx = x - mean_x;
        num += dx * (y - mean_y);
        den += dx * dx;
    }
    if den <= 1e-18 { 0.0 } else { num / den }
}

fn compute_band_flatness_stats(spectra: &FrameSpectra) -> ([f32; 6], [f32; 6]) {
    let mut means = [0.0_f32; 6];
    let mut vars = [0.0_f32; 6];
    if spectra.frame_psd.is_empty() {
        return (means, vars);
    }

    for (band_idx, &(low_hz, high_hz)) in FLATNESS_BANDS_HZ.iter().enumerate() {
        let nyquist = spectra.sample_rate_hz * 0.5;
        if low_hz >= nyquist {
            continue;
        }
        let capped_high = high_hz.min(nyquist - 50.0);
        let (start, end) = freq_to_bin_range(
            low_hz,
            capped_high,
            spectra.sample_rate_hz,
            spectra.num_bins,
        );
        if end <= start {
            continue;
        }
        #[allow(clippy::cast_precision_loss)]
        let bin_count = (end - start) as f64;
        let mut band_sfms = Vec::with_capacity(spectra.frame_psd.len());
        for frame in &spectra.frame_psd {
            let mut sum_log = 0.0;
            let mut sum_lin = 0.0;
            for &p in &frame[start..end] {
                let p_safe = p.max(EPS);
                sum_log += p_safe.ln();
                sum_lin += p_safe;
            }
            let geom = (sum_log / bin_count).exp();
            let arith = (sum_lin / bin_count).max(EPS);
            band_sfms.push((geom / arith).clamp(0.0, 1.0));
        }
        let (mean, var) = mean_and_variance(&band_sfms);
        means[band_idx] = to_finite_f32(mean);
        vars[band_idx] = to_finite_f32(var);
    }

    (means, vars)
}

fn compute_phase_coherence_quartiles(
    left: &[Vec<Complex64>],
    right: &[Vec<Complex64>],
    sample_rate_hz: f64,
) -> (f64, f64, f64) {
    let frame_count = left.len().min(right.len());
    if frame_count < 2 {
        return (1.0, 1.0, 1.0);
    }
    let num_bins = left[0].len();
    let nyquist = sample_rate_hz * 0.5;
    let (start, end) = freq_to_bin_range(
        150.0,
        16_000.0_f64.min(nyquist - 100.0),
        sample_rate_hz,
        num_bins,
    );
    if end <= start {
        return (1.0, 1.0, 1.0);
    }

    let mut coherences = Vec::with_capacity(end - start);
    for bin in start..end {
        let mut cross = Complex64::new(0.0, 0.0);
        let mut p_left = 0.0;
        let mut p_right = 0.0;
        for frame_idx in 0..frame_count {
            let xl = left[frame_idx][bin];
            let xr = right[frame_idx][bin];
            cross += xl * xr.conj();
            p_left += xl.norm_sqr();
            p_right += xr.norm_sqr();
        }
        let denom = (p_left * p_right).sqrt();
        if denom > 1e-20 {
            let coh = (cross.norm() / denom).clamp(0.0, 1.0);
            coherences.push(coh);
        }
    }

    if coherences.is_empty() {
        return (1.0, 1.0, 1.0);
    }
    coherences.sort_by(f64::total_cmp);
    (
        percentile_sorted(&coherences, 0.25),
        percentile_sorted(&coherences, 0.50),
        percentile_sorted(&coherences, 0.75),
    )
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    #[allow(clippy::cast_precision_loss)]
    let max_idx = (sorted.len() - 1) as f64;
    let pos = p.clamp(0.0, 1.0) * max_idx;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let lo = pos.floor() as usize;
    let hi = (lo + 1).min(sorted.len() - 1);
    #[allow(clippy::cast_precision_loss)]
    let frac = pos - (lo as f64);
    sorted[lo] * (1.0 - frac) + sorted[hi] * frac
}

fn compute_noise_floor_metrics(mono: &[f64], spectra: &FrameSpectra) -> (f64, f64, f64, f64) {
    let mut quiet_samples: Vec<f64> = Vec::new();
    let mut quiet_frame_indices: Vec<usize> = Vec::new();

    for (frame_idx, &rms) in spectra.frame_rms.iter().enumerate() {
        if (NOISE_FLOOR_MIN_AMP..=NOISE_FLOOR_MAX_AMP).contains(&rms) {
            quiet_frame_indices.push(frame_idx);
            let start = frame_idx * WELCH_HOP_SIZE;
            let end = (start + WELCH_HOP_SIZE).min(mono.len());
            quiet_samples.extend_from_slice(&mono[start..end]);
        }
    }

    if quiet_samples.len() < 64 {
        quiet_samples.clear();
        for &s in mono {
            let a = s.abs();
            if (NOISE_FLOOR_MIN_AMP..=NOISE_FLOOR_MAX_AMP).contains(&a) {
                quiet_samples.push(s);
            }
        }
    }

    let (entropy, kurtosis) = if quiet_samples.len() >= 16 {
        (
            shannon_entropy_bits(&quiet_samples, 32),
            sample_kurtosis(&quiet_samples),
        )
    } else {
        (0.0, 0.0)
    };

    let mut target_frames = quiet_frame_indices;
    if target_frames.is_empty() && !spectra.frame_rms.is_empty() {
        let mut ranked: Vec<(usize, f64)> = spectra.frame_rms.iter().copied().enumerate().collect();
        ranked.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        let take_n = (ranked.len() / 10).max(1);
        target_frames.extend(ranked.into_iter().take(take_n).map(|(idx, _)| idx));
    }

    if target_frames.is_empty() {
        return (entropy, kurtosis, 0.0, 0.0);
    }

    let nyquist = spectra.sample_rate_hz * 0.5;
    let (low_s, low_e) = freq_to_bin_range(20.0, 1000.0, spectra.sample_rate_hz, spectra.num_bins);
    let (hi_s, hi_e) = freq_to_bin_range(
        10_000.0,
        (nyquist - 50.0).max(10_000.0),
        spectra.sample_rate_hz,
        spectra.num_bins,
    );

    let mut total_energy = 0.0;
    let mut low_energy = 0.0;
    let mut high_energy = 0.0;
    for idx in target_frames {
        let psd = &spectra.frame_psd[idx];
        total_energy += psd.iter().skip(1).sum::<f64>();
        if low_e > low_s {
            low_energy += psd[low_s..low_e].iter().sum::<f64>();
        }
        if hi_e > hi_s {
            high_energy += psd[hi_s..hi_e].iter().sum::<f64>();
        }
    }

    if total_energy <= EPS {
        return (entropy, kurtosis, 0.0, 0.0);
    }
    (
        entropy,
        kurtosis,
        (low_energy / total_energy).clamp(0.0, 1.0),
        (high_energy / total_energy).clamp(0.0, 1.0),
    )
}

fn shannon_entropy_bits(samples: &[f64], num_bins: usize) -> f64 {
    if samples.len() < 2 || num_bins < 2 {
        return 0.0;
    }
    let mut min_v = f64::INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    for &s in samples {
        min_v = min_v.min(s);
        max_v = max_v.max(s);
    }
    let span = max_v - min_v;
    if span <= 1e-18 {
        return 0.0;
    }

    let mut counts = vec![0_usize; num_bins];
    #[allow(clippy::cast_precision_loss)]
    let bins_f = num_bins as f64;
    for &s in samples {
        let norm = ((s - min_v) / span).clamp(0.0, 1.0);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let idx = ((norm * bins_f).floor() as usize).min(num_bins - 1);
        counts[idx] += 1;
    }

    #[allow(clippy::cast_precision_loss)]
    let total = samples.len() as f64;
    let mut entropy = 0.0;
    for c in counts {
        if c > 0 {
            #[allow(clippy::cast_precision_loss)]
            let p = (c as f64) / total;
            entropy -= p * p.log2();
        }
    }
    entropy.max(0.0)
}

fn sample_kurtosis(samples: &[f64]) -> f64 {
    if samples.len() < 4 {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss)]
    let n = samples.len() as f64;
    let mean = samples.iter().sum::<f64>() / n;
    let mut m2 = 0.0;
    let mut m4 = 0.0;
    for &s in samples {
        let d = s - mean;
        let d2 = d * d;
        m2 += d2;
        m4 += d2 * d2;
    }
    let var = m2 / n;
    if var <= 1e-24 {
        0.0
    } else {
        (m4 / n) / (var * var)
    }
}

fn compute_micro_hole_metrics(spectra: &FrameSpectra) -> (f64, f64, f64, f64) {
    let t_len = spectra.frame_psd.len();
    let k_len = spectra.num_bins;
    if t_len < 3 || k_len < 6 {
        return (0.0, 0.0, 0.0, 0.0);
    }

    let mut log_spec: Vec<Vec<f64>> = Vec::with_capacity(t_len);
    for frame in &spectra.frame_psd {
        log_spec.push(frame.iter().map(|&p| 10.0 * p.max(EPS).log10()).collect());
    }

    let nyquist = spectra.sample_rate_hz * 0.5;
    let (lm_s, lm_e) = freq_to_bin_range(150.0, 1000.0, spectra.sample_rate_hz, k_len);
    let (hm_s, hm_e) = freq_to_bin_range(1000.0, 6000.0, spectra.sample_rate_hz, k_len);
    let (air_s, air_e) = freq_to_bin_range(
        10_000.0,
        16_000.0_f64.min(nyquist - 100.0),
        spectra.sample_rate_hz,
        k_len,
    );

    let mut total_holes = 0_usize;
    let mut sum_depth = 0.0_f64;

    let mut band_stats = [(0_usize, 0_usize); 3];
    let ranges = [(lm_s, lm_e), (hm_s, hm_e), (air_s, air_e)];

    for t in 1..t_len - 1 {
        for (b_idx, &(bs, be)) in ranges.iter().enumerate() {
            let safe_s = bs.max(2);
            let safe_e = be.min(k_len.saturating_sub(2));
            if safe_e <= safe_s {
                continue;
            }
            for k in safe_s..safe_e {
                band_stats[b_idx].1 += 1;
                let center = log_spec[t][k];
                let neighbor_mean = (log_spec[t][k - 2]
                    + log_spec[t][k - 1]
                    + log_spec[t][k + 1]
                    + log_spec[t][k + 2]
                    + log_spec[t - 1][k]
                    + log_spec[t + 1][k])
                    / 6.0;
                // Only flag genuine energy notches where neighbors carry signal above -90 dB.
                if neighbor_mean > -90.0 {
                    let drop = neighbor_mean - center;
                    if drop >= MICRO_HOLE_THRESHOLD_DB {
                        band_stats[b_idx].0 += 1;
                        total_holes += 1;
                        sum_depth += drop;
                    }
                }
            }
        }
    }

    let density = |idx: usize| -> f64 {
        let (hits, total) = band_stats[idx];
        if total == 0 {
            0.0
        } else {
            #[allow(clippy::cast_precision_loss)]
            let d = (hits as f64) / (total as f64);
            d
        }
    };
    let mean_depth = if total_holes == 0 {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        let m = sum_depth / (total_holes as f64);
        m
    };

    (density(0), density(1), density(2), mean_depth)
}

fn compute_brickwall_drop_db(mean_psd: &[f64], sample_rate_hz: f64, target_hz: f64) -> f64 {
    let nyquist = sample_rate_hz * 0.5;
    if target_hz + 500.0 >= nyquist {
        return 0.0;
    }

    let mut max_drop = 0.0_f64;
    let step_hz = 100.0;
    let mut center = target_hz - 500.0;
    while center <= target_hz + 500.0 {
        let (pre_s, pre_e) = freq_to_bin_range(
            (center - 500.0).max(50.0),
            center,
            sample_rate_hz,
            mean_psd.len(),
        );
        let (post_s, post_e) = freq_to_bin_range(
            center,
            (center + 500.0).min(nyquist - 50.0),
            sample_rate_hz,
            mean_psd.len(),
        );
        if pre_e > pre_s && post_e > post_s {
            #[allow(clippy::cast_precision_loss)]
            let pre_mean = mean_psd[pre_s..pre_e].iter().sum::<f64>() / ((pre_e - pre_s) as f64);
            #[allow(clippy::cast_precision_loss)]
            let post_mean =
                mean_psd[post_s..post_e].iter().sum::<f64>() / ((post_e - post_s) as f64);
            let drop_db = 10.0 * (pre_mean.max(EPS) / post_mean.max(EPS)).log10();
            max_drop = max_drop.max(drop_db);
        }
        center += step_hz;
    }
    max_drop.max(0.0)
}

fn compute_hf_to_mid_ratio_db(mean_psd: &[f64], sample_rate_hz: f64) -> f64 {
    let nyquist = sample_rate_hz * 0.5;
    let (mid_s, mid_e) = freq_to_bin_range(300.0, 3000.0, sample_rate_hz, mean_psd.len());
    let (hf_s, hf_e) = freq_to_bin_range(
        8000.0,
        16_000.0_f64.min(nyquist - 100.0),
        sample_rate_hz,
        mean_psd.len(),
    );
    if mid_e <= mid_s || hf_e <= hf_s {
        return 0.0;
    }
    let mid_e_sum: f64 = mean_psd[mid_s..mid_e].iter().sum();
    let hf_e_sum: f64 = mean_psd[hf_s..hf_e].iter().sum();
    10.0 * (hf_e_sum.max(EPS) / mid_e_sum.max(EPS)).log10()
}

fn compute_transient_flux_skewness(frame_psd: &[Vec<f64>]) -> f64 {
    if frame_psd.len() < 4 {
        return 0.0;
    }
    let mut fluxes = Vec::with_capacity(frame_psd.len() - 1);
    for pair in frame_psd.windows(2) {
        let mut flux = 0.0;
        for (&prev, &curr) in pair[0].iter().zip(pair[1].iter()).skip(1) {
            let diff = curr.max(0.0).sqrt() - prev.max(0.0).sqrt();
            if diff > 0.0 {
                flux += diff;
            }
        }
        fluxes.push(flux);
    }

    #[allow(clippy::cast_precision_loss)]
    let n = fluxes.len() as f64;
    let mean = fluxes.iter().sum::<f64>() / n;
    let mut m2 = 0.0;
    let mut m3 = 0.0;
    for &x in &fluxes {
        let d = x - mean;
        let d2 = d * d;
        m2 += d2;
        m3 += d2 * d;
    }
    let var = m2 / n;
    if var <= 1e-24 {
        0.0
    } else {
        let std = var.sqrt();
        (m3 / n) / (std * std * std)
    }
}

fn mean_and_variance(values: &[f64]) -> (f64, f64) {
    if values.is_empty() {
        return (0.0, 0.0);
    }
    #[allow(clippy::cast_precision_loss)]
    let n = values.len() as f64;
    let mean = values.iter().sum::<f64>() / n;
    let var = values.iter().map(|&v| (v - mean) * (v - mean)).sum::<f64>() / n;
    (mean, var)
}

#[allow(clippy::cast_possible_truncation)]
fn to_finite_f32(val: f64) -> f32 {
    if val.is_finite() { val as f32 } else { 0.0 }
}
