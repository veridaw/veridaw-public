//! Error types for the Ableton Live forensic adapter.

use forensic_types::ForensicTypeError;

/// Errors emitted while validating and parsing an Ableton Live project.
#[derive(Debug, thiserror::Error)]
pub enum AbletonError {
    /// Stream does not start with the `RFC 1952` gzip magic header or failed gzip decoding.
    #[error("invalid RFC 1952 gzip stream")]
    InvalidGzipStream,

    /// Decompressed `.als` XML stream exceeded the hard `512 MiB` safety limit.
    #[error("decompressed .als stream exceeded safety cap of {limit_bytes} bytes")]
    DecompressionLimitExceeded { limit_bytes: u64 },

    /// XML contained a forbidden `DOCTYPE` or external/custom entity (`OWASP XXE` defense).
    #[error("forbidden XML DOCTYPE or external entity detected (XXE defense)")]
    ForbiddenXmlEntity,

    /// XML syntax error or unexpected document structure.
    #[error("malformed Ableton XML stream: {0}")]
    MalformedXml(String),

    /// Missing or invalid `<Ableton>` root element or required version attributes.
    #[error("invalid <Ableton> root element: {0}")]
    InvalidRootElement(String),

    /// Host version is outside the supported Ableton Live 10, 11, and 12 range.
    #[error("unsupported Ableton Live version ({creator}, MajorVersion={major_version})")]
    UnsupportedHostVersion { creator: String, major_version: u32 },

    /// A relative path inside project metadata attempted path traversal or used an absolute path.
    #[error("unsafe project relative path rejected: {0}")]
    PathTraversalAttempt(String),

    /// Read failure from the abstract project source.
    #[error("project source read failed: {0}")]
    SourceIo(String),

    /// Post-extraction contract validation failed.
    #[error("forensic contract validation failed: {0}")]
    ContractValidation(#[from] ForensicTypeError),
}
