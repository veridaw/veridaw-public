//! Error definitions for `forensic-types`.

/// Validation and canonical serialization errors for the `VeriDAW` contract types.
#[derive(Debug, thiserror::Error)]
pub enum ForensicTypeError {
    /// Hex string length did not match the expected fixed byte count.
    #[error("invalid hex length for {kind}: expected {expected} hex chars, got {actual}")]
    InvalidHexLength {
        kind: &'static str,
        expected: usize,
        actual: usize,
    },

    /// Hex string contained uppercase or non-hexadecimal characters.
    #[error("invalid lowercase hex encoding for {kind}")]
    InvalidHexEncoding { kind: &'static str },

    /// A floating-point descriptor was `NaN` or infinite.
    #[error("non-finite floating-point value detected in {field}")]
    NonFiniteFloat { field: &'static str },

    /// Serialized `LatentSpectralTelemetry` exceeded its 2 KiB cap.
    #[error("LatentSpectralTelemetry JSON size {actual} exceeds limit {limit} bytes")]
    SpectralTelemetryTooLarge { actual: usize, limit: usize },

    /// The `ForensicDigest` assertion label did not equal `org.veridaw.audit`.
    #[error("invalid C2PA assertion label: expected `{expected}`, got `{actual}`")]
    InvalidAssertionLabel {
        expected: &'static str,
        actual: String,
    },

    /// Tempo automation points were not strictly increasing by beat or contained non-positive BPM.
    #[error("invalid tempo automation curve: {reason}")]
    InvalidTempoMap { reason: &'static str },

    /// Registry salt could not be decoded into 32 raw bytes.
    #[error("invalid registry salt hex: expected 64 lowercase hex chars")]
    InvalidSaltLength,

    /// Perceptual audio fingerprint failed structural or hex validation.
    #[error("invalid perceptual audio fingerprint: {reason}")]
    InvalidPerceptualFingerprint { reason: &'static str },

    /// Passive `VeriDAW Tap` witness failed structural, size, or digest verification.
    #[error("invalid tap witness: {reason}")]
    InvalidTapWitness { reason: &'static str },

    /// Canonical JSON serialization failed or encountered a non-finite number.
    #[error("canonical JSON serialization failed: {0}")]
    CanonicalJson(#[from] serde_json::Error),
}
