//! Compact, irreversible 32-scalar spectral telemetry (`LatentSpectralTelemetry`).

use crate::error::ForensicTypeError;
use crate::{
    LATENT_SPECTRAL_SCALAR_COUNT, MAX_LATENT_SPECTRAL_JSON_BYTES, to_canonical_json_bytes,
};
use serde::{Deserialize, Serialize};

/// Compact, irreversible vector of exactly 32 `f32` spectral descriptors (`< 2 KiB` JSON).
///
/// Breakdown: 5 spectral slopes + 6 flatness means + 6 flatness variances +
/// 3 stereo phase-coherence quartiles + 4 noise-floor stats (`-45` to `-70 dBFS`) +
/// 8 transient micro-hole / frequency-cliff probes = 32 scalars.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatentSpectralTelemetry {
    /// Spectral slope (`dB/kHz`) measured around `14 kHz`.
    pub slope_db_per_khz_14k: f32,
    /// Spectral slope (`dB/kHz`) measured around `16 kHz`.
    pub slope_db_per_khz_16k: f32,
    /// Spectral slope (`dB/kHz`) measured around `18 kHz`.
    pub slope_db_per_khz_18k: f32,
    /// Spectral slope (`dB/kHz`) measured around `20 kHz`.
    pub slope_db_per_khz_20k: f32,
    /// Spectral slope (`dB/kHz`) measured around `22 kHz`.
    pub slope_db_per_khz_22k: f32,

    /// Mean Wiener spectral flatness across 6 sub-bands:
    /// `[20-150 Hz, 150-1000 Hz, 1-4 kHz, 4-10 kHz, 10-16 kHz, 16-22 kHz]`.
    pub flatness_mean_bands: [f32; 6],
    /// Variance of Wiener spectral flatness across the same 6 sub-bands.
    pub flatness_var_bands: [f32; 6],

    /// 25th percentile of inter-channel stereo phase coherence.
    pub phase_coherence_q25: f32,
    /// 50th percentile (median) of inter-channel stereo phase coherence.
    pub phase_coherence_q50: f32,
    /// 75th percentile of inter-channel stereo phase coherence.
    pub phase_coherence_q75: f32,

    /// Shannon entropy of the residual noise floor (`-45` to `-70 dBFS`).
    pub noise_floor_shannon_entropy: f32,
    /// Excess kurtosis of the residual noise floor (`-45` to `-70 dBFS`).
    pub noise_floor_kurtosis: f32,
    /// Residual noise-floor energy ratio in the lower half of the spectrum.
    pub noise_floor_energy_ratio_low: f32,
    /// Residual noise-floor energy ratio in the upper half of the spectrum.
    pub noise_floor_energy_ratio_high: f32,

    /// Density of transient spectral micro-holes in low-mid frequencies.
    pub micro_hole_density_low_mid: f32,
    /// Density of transient spectral micro-holes in high-mid frequencies.
    pub micro_hole_density_high_mid: f32,
    /// Density of transient spectral micro-holes in air frequencies (`> 10 kHz`).
    pub micro_hole_density_air: f32,
    /// Mean depth (`dB`) of detected transient spectral micro-holes.
    pub micro_hole_mean_depth_db: f32,
    /// Maximum spectral drop (`dB`) over a `500 Hz` window around `16 kHz`.
    pub max_drop_db_500hz_around_16k: f32,
    /// Maximum spectral drop (`dB`) over a `500 Hz` window around `22.05 kHz`.
    pub max_drop_db_500hz_around_22k05: f32,
    /// High-frequency to mid-band energy ratio (`dB`).
    pub hf_to_mid_energy_ratio_db: f32,
    /// Skewness of transient spectral flux across frames.
    pub transient_spectral_flux_skewness: f32,
}

impl LatentSpectralTelemetry {
    /// Returns all 32 scalar descriptors in canonical fixed order.
    #[must_use]
    pub fn to_scalar_array(&self) -> [f32; LATENT_SPECTRAL_SCALAR_COUNT] {
        [
            self.slope_db_per_khz_14k,
            self.slope_db_per_khz_16k,
            self.slope_db_per_khz_18k,
            self.slope_db_per_khz_20k,
            self.slope_db_per_khz_22k,
            self.flatness_mean_bands[0],
            self.flatness_mean_bands[1],
            self.flatness_mean_bands[2],
            self.flatness_mean_bands[3],
            self.flatness_mean_bands[4],
            self.flatness_mean_bands[5],
            self.flatness_var_bands[0],
            self.flatness_var_bands[1],
            self.flatness_var_bands[2],
            self.flatness_var_bands[3],
            self.flatness_var_bands[4],
            self.flatness_var_bands[5],
            self.phase_coherence_q25,
            self.phase_coherence_q50,
            self.phase_coherence_q75,
            self.noise_floor_shannon_entropy,
            self.noise_floor_kurtosis,
            self.noise_floor_energy_ratio_low,
            self.noise_floor_energy_ratio_high,
            self.micro_hole_density_low_mid,
            self.micro_hole_density_high_mid,
            self.micro_hole_density_air,
            self.micro_hole_mean_depth_db,
            self.max_drop_db_500hz_around_16k,
            self.max_drop_db_500hz_around_22k05,
            self.hf_to_mid_energy_ratio_db,
            self.transient_spectral_flux_skewness,
        ]
    }

    /// Validates that all 32 scalars are finite and canonical JSON fits under `2048` bytes.
    pub fn validate(&self) -> Result<(), ForensicTypeError> {
        for scalar in self.to_scalar_array() {
            if !scalar.is_finite() {
                return Err(ForensicTypeError::NonFiniteFloat {
                    field: "LatentSpectralTelemetry",
                });
            }
        }
        let encoded = to_canonical_json_bytes(self)?;
        if encoded.len() >= MAX_LATENT_SPECTRAL_JSON_BYTES {
            return Err(ForensicTypeError::SpectralTelemetryTooLarge {
                actual: encoded.len(),
                limit: MAX_LATENT_SPECTRAL_JSON_BYTES,
            });
        }
        Ok(())
    }
}
