use std::io::Cursor;

use c2pa::assertions::DigitalSourceType;
use c2pa::{Builder, BuilderIntent, Reader, SigningAlg, create_signer};
use dsp_extractor::{AudioContainerHint, compute_pcm_audio_blake3_only};
use forensic_types::{
    Blake3Hex, C2PA_AUDIT_ASSERTION_LABEL, CertificateStatus, Ed25519PublicKeyHex,
    FORENSIC_SCHEMA_VERSION, SignedCertificateRecord, StaticRevocationIndex,
};
use serde::{Deserialize, Serialize};

use crate::error::AuditorError;
use crate::registry_loader::{verify_revocation_index, verify_signed_certificate};

/// `C2PA` custom assertion embedded inside `org.veridaw.audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VeridawC2paAssertion {
    /// Contract schema version (`1.0.0`).
    pub schema_version: String,
    /// Canonical `C2PA` assertion label (`org.veridaw.audit`).
    pub assertion_label: String,
    /// Authoritative `Ed25519`-countersigned [`SignedCertificateRecord`].
    pub certificate: SignedCertificateRecord,
}

/// Offline verification result returned when inspecting a `C2PA`-sealed Master export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedVerificationReport {
    /// Live decoded `pcm_audio_blake3` measured from the audio stream.
    pub pcm_audio_blake3: Blake3Hex,
    /// Countersigned authority certificate extracted from `org.veridaw.audit`.
    pub certificate: SignedCertificateRecord,
    /// Effective certificate status (overridden by `StaticRevocationIndex` when provided).
    pub effective_status: CertificateStatus,
    /// Sequence number of the verified revocation index if one was consulted.
    pub revocation_index_sequence: Option<u64>,
    /// Authorized reason code from the revocation index if matched.
    pub status_reason_code: Option<String>,
    /// True when the outer `C2PA` manifest store cryptographic integrity passed (`Valid` or `Trusted`,
    /// or failed solely on external X.509 trust-list warnings without any hash/signature mismatch).
    #[serde(default)]
    pub c2pa_envelope_valid: bool,
    /// Raw outer `C2PA` validation state (`"trusted"`, `"valid"`, or `"invalid"`).
    #[serde(default)]
    pub c2pa_validation_state: String,
}

/// Evaluates whether a `C2PA` [`Reader`] shows intact outer cryptographic hashes and signatures.
#[must_use]
pub fn evaluate_c2pa_envelope_integrity(reader: &Reader) -> (bool, String) {
    let state_str = match reader.validation_state() {
        c2pa::ValidationState::Trusted => "trusted",
        c2pa::ValidationState::Valid => "valid",
        c2pa::ValidationState::Invalid => "invalid",
    };
    let has_crypto_failure = reader.validation_status().is_some_and(|statuses| {
        statuses.iter().any(|st| {
            !st.passed()
                && (st.code().contains("mismatch")
                    || st.code().contains("corrupt")
                    || st.code().contains("tamper")
                    || st.code().contains("claimSignature.invalid")
                    || st.code().contains("jumbf"))
        })
    });
    let valid = if matches!(reader.validation_state(), c2pa::ValidationState::Invalid) {
        // Check whether Invalid was caused only by external X.509 trust-list absence vs real tampering.
        reader
            .validation_status()
            .is_some_and(|statuses| !statuses.is_empty() && !has_crypto_failure)
    } else {
        !has_crypto_failure
    };
    (valid, state_str.to_owned())
}

/// Resolves the `C2PA` MIME type strictly for sealable lossless audio containers (`WAV`, `FLAC`).
pub fn resolve_seal_mime(
    bytes: &[u8],
    hint: AudioContainerHint,
) -> Result<&'static str, AuditorError> {
    match hint {
        AudioContainerHint::Wav => Ok("audio/wav"),
        AudioContainerHint::Flac => Ok("audio/flac"),
        AudioContainerHint::Aiff => Err(AuditorError::C2paSealFailed(
            "AIFF containers do not support embedded C2PA JUMBF sealing; export WAV or FLAC"
                .to_owned(),
        )),
        AudioContainerHint::Auto => {
            if bytes.starts_with(b"RIFF") || bytes.starts_with(b"RF64") {
                Ok("audio/wav")
            } else if bytes.starts_with(b"fLaC") {
                Ok("audio/flac")
            } else {
                Err(AuditorError::C2paSealFailed(
                    "unrecognized or unsupported audio container for C2PA JUMBF sealing".to_owned(),
                ))
            }
        }
    }
}

/// Embeds an authoritative [`SignedCertificateRecord`] into a `WAV` or `FLAC` Master export inside
/// the custom `org.veridaw.audit` `C2PA` assertion, strictly verifying `Ed25519` and PCM invariance.
pub fn seal_master_with_c2pa(
    master_bytes: &[u8],
    container_hint: AudioContainerHint,
    cert: &SignedCertificateRecord,
    c2pa_cert_chain_pem: &[u8],
    c2pa_private_key_pem: &[u8],
    alg: SigningAlg,
    expected_authority_pubkey: Option<&Ed25519PublicKeyHex>,
) -> Result<Vec<u8>, AuditorError> {
    verify_signed_certificate(cert, expected_authority_pubkey)?;
    let (_, actual_pcm_blake3) = compute_pcm_audio_blake3_only(master_bytes, container_hint)?;
    if actual_pcm_blake3 != cert.payload.pcm_audio_blake3 {
        return Err(AuditorError::PcmHashMismatch {
            expected: cert.payload.pcm_audio_blake3.as_str().to_owned(),
            actual: actual_pcm_blake3.as_str().to_owned(),
        });
    }

    let mime = resolve_seal_mime(master_bytes, container_hint)?;
    let assertion = VeridawC2paAssertion {
        schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
        assertion_label: C2PA_AUDIT_ASSERTION_LABEL.to_owned(),
        certificate: cert.clone(),
    };

    let mut builder = Builder::default();
    builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCreation));
    builder
        .add_assertion(C2PA_AUDIT_ASSERTION_LABEL, &assertion)
        .map_err(|err| AuditorError::C2paSealFailed(err.to_string()))?;

    let signer = create_signer::from_keys(c2pa_cert_chain_pem, c2pa_private_key_pem, alg, None)
        .map_err(|err| AuditorError::C2paSealFailed(err.to_string()))?;

    let mut source = Cursor::new(master_bytes);
    let mut output = Cursor::new(Vec::new());
    builder
        .sign(signer.as_ref(), mime, &mut source, &mut output)
        .map_err(|err| AuditorError::C2paSealFailed(err.to_string()))?;

    let sealed_bytes = output.into_inner();
    let report = inspect_sealed_audio(
        &sealed_bytes,
        container_hint,
        expected_authority_pubkey,
        None,
    )?;
    if report.pcm_audio_blake3 != actual_pcm_blake3 {
        return Err(AuditorError::PcmHashMismatch {
            expected: actual_pcm_blake3.as_str().to_owned(),
            actual: report.pcm_audio_blake3.as_str().to_owned(),
        });
    }

    Ok(sealed_bytes)
}

/// Verifies a `C2PA`-sealed `WAV` or `FLAC` audio export strictly offline: checks live decoded PCM
/// hash, `Ed25519` authority signature, and optional signed [`StaticRevocationIndex`] lookup.
pub fn inspect_sealed_audio(
    audio_bytes: &[u8],
    container_hint: AudioContainerHint,
    expected_authority_pubkey: Option<&Ed25519PublicKeyHex>,
    revocation_index: Option<&StaticRevocationIndex>,
) -> Result<SealedVerificationReport, AuditorError> {
    let (_, live_pcm_blake3) = compute_pcm_audio_blake3_only(audio_bytes, container_hint)?;
    let mime = resolve_seal_mime(audio_bytes, container_hint)?;

    let reader = Reader::default()
        .with_stream(mime, Cursor::new(audio_bytes))
        .map_err(|err| AuditorError::C2paSealFailed(err.to_string()))?;
    let (c2pa_envelope_valid, c2pa_validation_state) = evaluate_c2pa_envelope_integrity(&reader);
    let manifest = reader
        .active_manifest()
        .ok_or(AuditorError::C2paAssertionMissing)?;
    let assertion: VeridawC2paAssertion = manifest
        .find_assertion(C2PA_AUDIT_ASSERTION_LABEL)
        .map_err(|_| AuditorError::C2paAssertionMissing)?;

    if assertion.assertion_label != C2PA_AUDIT_ASSERTION_LABEL {
        return Err(AuditorError::C2paAssertionMissing);
    }

    verify_signed_certificate(&assertion.certificate, expected_authority_pubkey)?;

    if assertion.certificate.payload.pcm_audio_blake3 != live_pcm_blake3 {
        return Err(AuditorError::PcmHashMismatch {
            expected: assertion
                .certificate
                .payload
                .pcm_audio_blake3
                .as_str()
                .to_owned(),
            actual: live_pcm_blake3.as_str().to_owned(),
        });
    }

    let mut effective_status = assertion.certificate.payload.status;
    let mut revocation_index_sequence = None;
    let mut status_reason_code = None;

    if let Some(index) = revocation_index {
        verify_revocation_index(index, expected_authority_pubkey)?;
        revocation_index_sequence = Some(index.payload.index_sequence);
        if let Some(entry) = index.payload.entries_by_pcm_blake3.get(&live_pcm_blake3) {
            effective_status = entry.status;
            status_reason_code = Some(entry.status_reason_code.clone());
        }
    }

    Ok(SealedVerificationReport {
        pcm_audio_blake3: live_pcm_blake3,
        certificate: assertion.certificate,
        effective_status,
        revocation_index_sequence,
        status_reason_code,
        c2pa_envelope_valid,
        c2pa_validation_state,
    })
}
