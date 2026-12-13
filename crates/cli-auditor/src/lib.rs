#![forbid(unsafe_code)]

//! `VeriDAW` offline zero-knowledge musician auditor and `C2PA` `JUMBF` sealer (`cli-auditor`, Crate P4).

pub mod atomic_io;
pub mod c2pa_seal;
pub mod error;
pub mod pipeline;
pub mod registry_loader;

pub use atomic_io::{read_file_bytes, write_file_atomic};
pub use c2pa_seal::{
    SealedVerificationReport, VeridawC2paAssertion, inspect_sealed_audio, resolve_seal_mime,
    seal_master_with_c2pa,
};
pub use error::AuditorError;
pub use pipeline::{
    AuditProjectOutput, AuditProjectRequest, PreflightRecommendation, PreflightReport,
    audit_ableton_project, preflight_ableton_project,
};
pub use registry_loader::{
    PINNED_AUTHORITY_PUBLIC_KEY_HEX, PINNED_PQ_AUTHORITY_KEY_ID,
    PINNED_PQ_AUTHORITY_PUBLIC_KEY_HEX, REGISTRY_BIN_MAGIC, classify_active_plugins,
    load_and_verify_registry, pinned_authority_pubkey, pinned_pq_authority_pubkey,
    verify_ed25519_strict, verify_revocation_index, verify_signed_certificate,
    verify_slh_dsa_strict,
};

/// Fast deterministic post-build self-check invoked by `veridaw-cli --smoke-test`.
pub fn run_smoke_test() -> Result<(), AuditorError> {
    let pk = pinned_authority_pubkey()?;
    if pk.as_str() != PINNED_AUTHORITY_PUBLIC_KEY_HEX {
        return Err(AuditorError::CertificateVerificationFailed(
            "pinned authority key mismatch".to_owned(),
        ));
    }
    if forensic_types::C2PA_AUDIT_ASSERTION_LABEL != "org.veridaw.audit" {
        return Err(AuditorError::C2paAssertionMissing);
    }
    Ok(())
}
