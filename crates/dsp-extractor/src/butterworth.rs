use std::f64::consts::{FRAC_1_SQRT_2, PI};

/// Normalized Direct-Form II Transposed biquad coefficients (`a0 = 1.0`).
#[derive(Debug, Clone, Copy)]
pub struct BiquadCoeffs {
    b0: f64,
    b1: f64,
    b2: f64,
    a1: f64,
    a2: f64,
}

impl BiquadCoeffs {
    /// Bilinear-transform Butterworth 2nd-order lowpass (`Q = 1/sqrt(2)`).
    #[must_use]
    pub fn butterworth_lowpass(cutoff_hz: f64, sample_rate_hz: f64) -> Self {
        let clamped = cutoff_hz.clamp(1.0, sample_rate_hz * 0.45);
        let w0 = 2.0 * PI * clamped / sample_rate_hz;
        let cos_w0 = w0.cos();
        let alpha = w0.sin() / (2.0 * FRAC_1_SQRT_2);

        let b0 = (1.0 - cos_w0) * 0.5;
        let b1 = 1.0 - cos_w0;
        let b2 = b0;
        let a0 = 1.0 + alpha;
        let a1 = -2.0 * cos_w0;
        let a2 = 1.0 - alpha;

        Self {
            b0: b0 / a0,
            b1: b1 / a0,
            b2: b2 / a0,
            a1: a1 / a0,
            a2: a2 / a0,
        }
    }

    /// Bilinear-transform Butterworth 2nd-order highpass (`Q = 1/sqrt(2)`).
    #[must_use]
    pub fn butterworth_highpass(cutoff_hz: f64, sample_rate_hz: f64) -> Self {
        let clamped = cutoff_hz.clamp(1.0, sample_rate_hz * 0.45);
        let w0 = 2.0 * PI * clamped / sample_rate_hz;
        let cos_w0 = w0.cos();
        let alpha = w0.sin() / (2.0 * FRAC_1_SQRT_2);

        let b0 = f64::midpoint(1.0, cos_w0);
        let b1 = -(1.0 + cos_w0);
        let b2 = b0;
        let a0 = 1.0 + alpha;
        let a1 = -2.0 * cos_w0;
        let a2 = 1.0 - alpha;

        Self {
            b0: b0 / a0,
            b1: b1 / a0,
            b2: b2 / a0,
            a1: a1 / a0,
            a2: a2 / a0,
        }
    }

    fn process_in_place(&self, signal: &mut [f64]) {
        let mut z1 = 0.0_f64;
        let mut z2 = 0.0_f64;
        for sample in signal {
            let x = *sample;
            let y = self.b0 * x + z1;
            z1 = self.b1 * x - self.a1 * y + z2;
            z2 = self.b2 * x - self.a2 * y;
            *sample = y;
        }
    }
}

/// Applies an exact zero-phase 4th-order Butterworth bandpass filter (`filtfilt` of cascaded
/// 2nd-order Butterworth highpass + 2nd-order Butterworth lowpass with odd reflection padding).
#[must_use]
pub fn zero_phase_butterworth_bandpass(
    signal: &[f64],
    low_hz: f64,
    high_hz: f64,
    sample_rate_hz: f64,
) -> Vec<f64> {
    if signal.len() < 8 {
        return signal.to_vec();
    }

    let safe_low = low_hz.clamp(1.0, sample_rate_hz * 0.42);
    let safe_high = high_hz.clamp(safe_low + 1.0, sample_rate_hz * 0.45);

    let hp = BiquadCoeffs::butterworth_highpass(safe_low, sample_rate_hz);
    let lp = BiquadCoeffs::butterworth_lowpass(safe_high, sample_rate_hz);

    let pad_len = (signal.len() - 1).min(128);
    let mut padded = Vec::with_capacity(signal.len() + 2 * pad_len);

    // Odd reflection padding at leading and trailing boundaries minimizes startup transients.
    let first = signal[0];
    for idx in (1..=pad_len).rev() {
        padded.push(2.0 * first - signal[idx]);
    }
    padded.extend_from_slice(signal);
    let last = signal[signal.len() - 1];
    let n = signal.len();
    for idx in 1..=pad_len {
        padded.push(2.0 * last - signal[n - 1 - idx]);
    }

    // Forward pass (2nd-order HP + 2nd-order LP).
    hp.process_in_place(&mut padded);
    lp.process_in_place(&mut padded);

    // Backward pass yields 4th-order magnitude roll-off and exact zero phase distortion.
    padded.reverse();
    hp.process_in_place(&mut padded);
    lp.process_in_place(&mut padded);
    padded.reverse();

    padded[pad_len..pad_len + n].to_vec()
}
