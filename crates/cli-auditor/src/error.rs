use adapter_ableton::AbletonError;
use dsp_extractor::DspExtractorError;
use forensic_types::ForensicTypeError;
use thiserror::Error;

/// Errors returned by the offline `VeriDAW` `cli-auditor` crate and `veridaw-cli` binary.
#[derive(Debug, Error)]
pub enum AuditorError {
    /// Error propagated from the Ableton Live adapter.
    #[error(transparent)]
    Ableton(#[from] AbletonError),

    /// Error propagated from the pure-Rust `DSP` extractor.
    #[error(transparent)]
    Dsp(#[from] DspExtractorError),

    /// Contract validation error propagated from `forensic-types`.
    #[error(transparent)]
    ForensicType(#[from] ForensicTypeError),

    /// Ableton project directory layout is missing or ambiguous.
    #[error("invalid DAW project layout: {0}")]
    InvalidProject(String),

    /// Salted registry failed `Ed25519` or format verification.
    #[error("registry verification failed: {0}")]
    RegistryVerificationFailed(String),

    /// Authority certificate or revocation index failed `Ed25519` strict verification.
    #[error("certificate or index verification failed: {0}")]
    CertificateVerificationFailed(String),

    /// Decoded canonical `PCM` digest did not match the certified `pcm_audio_blake3`.
    #[error("canonical PCM hash mismatch: expected {expected}, got {actual}")]
    PcmHashMismatch {
        /// Digest committed inside the signed certificate.
        expected: String,
        /// Live `pcm_audio_blake3` decoded from audio bytes.
        actual: String,
    },

    /// `C2PA` offline JUMBF sealing or parsing failed.
    #[error("C2PA JUMBF sealing/reading error: {0}")]
    C2paSealFailed(String),

    /// `C2PA` container did not carry an `org.veridaw.audit` assertion.
    #[error("missing org.veridaw.audit C2PA assertion in audio container")]
    C2paAssertionMissing,

    /// Defensive zero-knowledge check detected path/name leakage in serialized `ForensicDigest`.
    #[error("zero-knowledge leak guard triggered: {0}")]
    ZeroKnowledgeViolation(String),

    /// Filesystem I/O failure.
    #[error("filesystem I/O failure: {0}")]
    Io(String),

    /// `JSON` encoding/decoding error.
    #[error(transparent)]
    Json(#[from] serde_json::Error),

    /// `CBOR` decoding error.
    #[error("CBOR decoding failed: {0}")]
    Cbor(String),
}
