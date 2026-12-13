use forensic_types::ForensicTypeError;
use thiserror::Error;

/// Errors returned by the `VeriDAW` `dsp-extractor` crate.
#[derive(Debug, Error)]
pub enum DspExtractorError {
    /// Audio buffer contains zero frames.
    #[error("audio stream contains zero sample frames")]
    EmptyAudio,

    /// Container exceeds the configured anti-DoS byte ceiling.
    #[error("audio container size {size_bytes} exceeds limit {max_bytes} bytes")]
    ContainerTooLarge {
        /// Actual input byte count.
        size_bytes: usize,
        /// Configured ceiling in bytes.
        max_bytes: usize,
    },

    /// Container format could not be probed or decoded.
    #[error("unsupported or malformed audio container: {0}")]
    UnsupportedOrMalformedContainer(String),

    /// Sample specification is invalid (zero rate or zero channels, or rate mismatch mid-stream).
    #[error("invalid audio specification: sample_rate_hz={sample_rate_hz}, channels={channels}")]
    InvalidAudioSpec {
        /// Sample rate in Hz.
        sample_rate_hz: u32,
        /// Channel count.
        channels: u16,
    },

    /// Decoded `PCM` stream produced non-finite samples (`NaN` or infinite).
    #[error("decoded PCM sample is non-finite")]
    NonFiniteSample,

    /// Broadcast Wave Format `bext` chunk is truncated or structurally invalid.
    #[error("malformed BWF bext chunk: {0}")]
    BwfBextMalformed(String),

    /// Unexpected internal error while inspecting a `C2PA` stream.
    #[error("offline C2PA inspection failed: {0}")]
    C2paProbeFailed(String),

    /// Signal is too short to form at least one spectral window.
    #[error("insufficient signal length: {frames} frames, minimum {required} required")]
    InsufficientSignal {
        /// Actual sample frame count.
        frames: usize,
        /// Required minimum sample frame count.
        required: usize,
    },

    /// Tempo automation map violates monotonicity or bounds.
    #[error("invalid tempo automation map: {0}")]
    InvalidTempoMap(String),

    /// Error propagated from `forensic-types` validation.
    #[error(transparent)]
    ForensicType(#[from] ForensicTypeError),
}
