use std::f64::consts::PI;

use forensic_types::PerceptualAudioFingerprint;
use realfft::RealFftPlanner;

use crate::decoder::DecodedPcm;
use crate::error::DspExtractorError;

/// Canonical algorithm tag stored in [`PerceptualAudioFingerprint::algorithm`].
pub const PERCEPTUAL_FP_ALGORITHM: &str = "veridaw-subband-energy-diff-v1";

/// Frame hop in milliseconds (`500 ms`).
pub const PERCEPTUAL_FP_HOP_MS: u32 = 500;

const NUM_LOG_BANDS: usize = 33;
const FP_MIN_FREQ_HZ: f64 = 300.0;
const FP_MAX_FREQ_HZ: f64 = 3600.0;
const MAX_FP_FRAMES: usize = 256;
const MAX_ALIGN_SHIFT_FRAMES: isize = 4;

/// Computes a compact, gain- and lossy-transcode-resilient perceptual audio fingerprint (`<= 2 KiB`).
pub fn compute_perceptual_fingerprint(
    decoded: &DecodedPcm,
) -> Result<PerceptualAudioFingerprint, DspExtractorError> {
    let mono = decoded.mono_samples();
    let rate = decoded.format.sample_rate_hz;
    if mono.is_empty() || rate == 0 {
        return Err(DspExtractorError::EmptyAudio);
    }

    let win_size = if rate >= 44_100 {
        4096_usize
    } else {
        2048_usize
    };
    if mono.len() < win_size {
        return Err(DspExtractorError::InsufficientSignal {
            frames: mono.len(),
            required: win_size,
        });
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let hop_frames =
        (((f64::from(PERCEPTUAL_FP_HOP_MS) / 1000.0) * f64::from(rate)).round() as usize).max(1);

    let hann: Vec<f64> = (0..win_size)
        .map(|i| {
            #[allow(clippy::cast_precision_loss)]
            let denom = (win_size - 1) as f64;
            #[allow(clippy::cast_precision_loss)]
            let x = (i as f64) / denom;
            0.5 * (1.0 - (2.0 * PI * x).cos())
        })
        .collect();

    let mut planner = RealFftPlanner::<f64>::new();
    let r2c = planner.plan_fft_forward(win_size);
    let mut time_buf = r2c.make_input_vec();
    let mut spectrum = r2c.make_output_vec();

    let band_edges = build_log_band_edges();
    let bin_hz = f64::from(rate) / {
        #[allow(clippy::cast_precision_loss)]
        {
            win_size as f64
        }
    };

    let mut band_log_energies: Vec<[f64; NUM_LOG_BANDS]> = Vec::new();
    let mut start = 0_usize;
    while start + win_size <= mono.len() && band_log_energies.len() <= MAX_FP_FRAMES {
        for (dst, (&src, &w)) in time_buf
            .iter_mut()
            .zip(mono[start..start + win_size].iter().zip(hann.iter()))
        {
            *dst = src * w;
        }
        r2c.process(&mut time_buf, &mut spectrum)
            .map_err(|err| DspExtractorError::UnsupportedOrMalformedContainer(err.to_string()))?;

        let mut raw_energies = [0.0_f64; NUM_LOG_BANDS];
        for m in 0..NUM_LOG_BANDS {
            let f_lo = band_edges[m];
            let f_hi = band_edges[m + 1];
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let k_lo = ((f_lo / bin_hz).ceil() as usize).clamp(1, spectrum.len().saturating_sub(1));
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let k_hi = ((f_hi / bin_hz).floor() as usize).clamp(k_lo, spectrum.len() - 1);

            let mut sum_p = 0.0_f64;
            let mut count = 0_usize;
            for c in &spectrum[k_lo..=k_hi] {
                sum_p += c.re * c.re + c.im * c.im;
                count += 1;
            }
            if count == 0 {
                let center = f64::midpoint(f_lo, f_hi);
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let k_near =
                    ((center / bin_hz).round() as usize).clamp(1, spectrum.len().saturating_sub(1));
                let c = spectrum[k_near];
                sum_p = c.re * c.re + c.im * c.im;
                count = 1;
            }
            #[allow(clippy::cast_precision_loss)]
            {
                raw_energies[m] = sum_p / (count as f64);
            }
        }
        let peak_p = raw_energies.iter().copied().fold(0.0_f64, f64::max);
        let floor_p = (peak_p * 1e-6).max(1e-18);
        let mut energies = [0.0_f64; NUM_LOG_BANDS];
        for m in 0..NUM_LOG_BANDS {
            energies[m] = (raw_energies[m] + floor_p).ln();
        }
        band_log_energies.push(energies);
        start = start.saturating_add(hop_frames);
    }

    let (frame_count, raw_bytes) = encode_fingerprint_words(&band_log_energies);

    let fp = PerceptualAudioFingerprint {
        algorithm: PERCEPTUAL_FP_ALGORITHM.to_owned(),
        hop_seconds_x1000: PERCEPTUAL_FP_HOP_MS,
        frame_count: u32::try_from(frame_count).unwrap_or(u32::MAX),
        bit_blocks_hex: encode_lowercase_hex(&raw_bytes),
    };
    fp.validate()?;
    Ok(fp)
}

fn encode_fingerprint_words(band_log_energies: &[[f64; NUM_LOG_BANDS]]) -> (usize, Vec<u8>) {
    let mut raw_bytes = Vec::with_capacity(band_log_energies.len() * 4);
    let frame_count: usize;
    if band_log_energies.len() >= 2 {
        let usable = (band_log_energies.len() - 1).min(MAX_FP_FRAMES);
        frame_count = usable;
        for n in 1..=usable {
            let prev = &band_log_energies[n - 1];
            let curr = &band_log_energies[n];
            let mut word = 0_u32;
            for m in 0..32 {
                let diff = (curr[m] - curr[m + 1]) - (prev[m] - prev[m + 1]);
                if diff > 0.0 {
                    word |= 1_u32 << m;
                }
            }
            raw_bytes.extend_from_slice(&word.to_be_bytes());
        }
    } else {
        frame_count = 1;
        let curr = &band_log_energies[0];
        let mut word = 0_u32;
        for m in 0..32 {
            if curr[m] - curr[m + 1] > 0.0 {
                word |= 1_u32 << m;
            }
        }
        raw_bytes.extend_from_slice(&word.to_be_bytes());
    }
    (frame_count, raw_bytes)
}

/// Computes normalized bit similarity `[0.0, 1.0]` between two perceptual fingerprints across `±4` frame shifts.
pub fn compare_perceptual_fingerprints(
    a: &PerceptualAudioFingerprint,
    b: &PerceptualAudioFingerprint,
) -> Result<f64, DspExtractorError> {
    a.validate()?;
    b.validate()?;
    if a.algorithm != b.algorithm || a.hop_seconds_x1000 != b.hop_seconds_x1000 {
        return Ok(0.0);
    }
    let words_a = decode_words(&a.bit_blocks_hex)?;
    let words_b = decode_words(&b.bit_blocks_hex)?;
    if words_a.is_empty() || words_b.is_empty() {
        return Ok(0.0);
    }

    let min_overlap = (words_a.len().min(words_b.len()) / 2).max(1);
    let mut best_sim = 0.0_f64;

    for shift in -MAX_ALIGN_SHIFT_FRAMES..=MAX_ALIGN_SHIFT_FRAMES {
        let (a_start, b_start) = if shift >= 0 {
            #[allow(clippy::cast_sign_loss)]
            (shift as usize, 0_usize)
        } else {
            #[allow(clippy::cast_sign_loss)]
            (0_usize, (-shift) as usize)
        };
        if a_start >= words_a.len() || b_start >= words_b.len() {
            continue;
        }
        let overlap = (words_a.len() - a_start).min(words_b.len() - b_start);
        if overlap < min_overlap {
            continue;
        }
        let mut bit_errors = 0_u64;
        for (&wa, &wb) in words_a[a_start..a_start + overlap]
            .iter()
            .zip(words_b[b_start..b_start + overlap].iter())
        {
            bit_errors = bit_errors.saturating_add(u64::from((wa ^ wb).count_ones()));
        }
        #[allow(clippy::cast_precision_loss)]
        let total_bits = (overlap * 32) as f64;
        #[allow(clippy::cast_precision_loss)]
        let sim = (1.0 - (bit_errors as f64) / total_bits).clamp(0.0, 1.0);
        if sim > best_sim {
            best_sim = sim;
        }
    }

    Ok(best_sim)
}

fn build_log_band_edges() -> [f64; NUM_LOG_BANDS + 1] {
    let mut edges = [0.0_f64; NUM_LOG_BANDS + 1];
    let ratio = FP_MAX_FREQ_HZ / FP_MIN_FREQ_HZ;
    #[allow(clippy::cast_precision_loss)]
    let denom = NUM_LOG_BANDS as f64;
    for (idx, edge) in edges.iter_mut().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let frac = (idx as f64) / denom;
        *edge = FP_MIN_FREQ_HZ * ratio.powf(frac);
    }
    edges
}

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

fn hex_nibble(b: u8) -> Result<u8, DspExtractorError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(DspExtractorError::UnsupportedOrMalformedContainer(
            "invalid hex character in perceptual fingerprint".to_owned(),
        )),
    }
}

fn decode_words(hex_str: &str) -> Result<Vec<u32>, DspExtractorError> {
    let raw = hex_str.as_bytes();
    if raw.len() % 2 != 0 {
        return Err(DspExtractorError::UnsupportedOrMalformedContainer(
            "odd hex length in perceptual fingerprint".to_owned(),
        ));
    }
    let mut bytes = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        bytes.push((hi << 4) | lo);
    }
    let mut words = Vec::with_capacity(bytes.len() / 4);
    for chunk in bytes.chunks_exact(4) {
        words.push(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    Ok(words)
}
