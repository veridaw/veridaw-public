#![forbid(unsafe_code)]

//! `VeriDAW` client-side WebAssembly verifier (`wasm-verifier`, Crate P5).
//!
//! Runs strictly in browser RAM (`wasm32-unknown-unknown`) with zero audio/project uploads,
//! zero cookies, and strict `Ed25519` verification (`VerifyingKey::verify_strict`).

use std::collections::{BTreeSet, HashMap};
use std::io::Cursor;

use adapter_ableton::backup_diff::BackupFileInput;
use adapter_ableton::plugin_extract::sanitize_relative_path;
use adapter_ableton::sample_extract::classify_sample_path;
use adapter_ableton::{InMemoryProjectSource, LocalParsedProject, parse_project_local};
use c2pa::{Error as C2paError, Reader};
use dsp_extractor::{
    ArrangementAudioClip, AudioContainerHint, LONG_SAMPLE_THRESHOLD_SECONDS,
    analyze_stem_split_forensics, compare_perceptual_fingerprints,
    compute_latent_spectral_telemetry, compute_master_arrangement_correlations_dual,
    compute_midi_onset_master_correlation, compute_pcm_audio_blake3_only,
    compute_perceptual_fingerprint, decode_audio_bytes, inspect_long_sample, parse_bwf_bext,
    probe_c2pa_stream, seconds_to_beats, verify_master_against_tap_witness,
};
use ed25519_dalek::{Signature, VerifyingKey};
use fips205::slh_dsa_sha2_128s::PublicKey as SlhPublicKey;
use fips205::traits::{SerDes as _, Verifier as _};
use forensic_types::{
    Blake3Hex, C2PA_AUDIT_ASSERTION_LABEL, CertificateStatus, Ed25519PublicKeyHex,
    Ed25519SignatureHex, FORENSIC_SCHEMA_VERSION, ForensicDigest, HostDawKind,
    LongSampleSpectralEntry, MasterTapWitness, PQ_ALGORITHM_SLH_DSA_SHA2_128S,
    PQ_CTX_CERTIFICATE_V1, PQ_CTX_REGISTRY_V1, PQ_CTX_REVOCATION_INDEX_V1, PcmFormatSummary,
    PluginClass, PluginClassificationSummary, RevocationIndexEntry, SampleCategory, Sha256Hex,
    SignedCertificateRecord, SignedPluginsRegistry, SlhDsaPublicKeyHex, SlhDsaSignatureHex,
    StaticRevocationIndex, StemSplitForensics, StructuralIndicators, TrackKind,
    compute_salted_plugin_hash,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use wasm_bindgen::prelude::wasm_bindgen;

/// Magic 8-byte header identifying binary `CBOR`-encoded Strate B `plugins_registry.bin`.
pub const REGISTRY_BIN_MAGIC: &[u8; 8] = b"VDAWREG1";

/// Pinned production authority key identifier.
pub const PINNED_AUTHORITY_KEY_ID: &str = "veridaw-auth-2026-v1";

/// Pinned production authority `Ed25519` public key (`64` lowercase hex chars).
pub const PINNED_AUTHORITY_PUBLIC_KEY_HEX: &str =
    "9112e9066267efb2277fac8a40cfab001aac4c63c92a5031597e0fe23c7c6b4d";

/// Pinned production post-quantum key identifier (`SLH-DSA-SHA2-128s`, NIST FIPS 205).
pub const PINNED_PQ_AUTHORITY_KEY_ID: &str = "veridaw-pq-2026-v1";

/// Pinned production post-quantum `SLH-DSA-SHA2-128s` public key (`64` lowercase hex chars).
pub const PINNED_PQ_AUTHORITY_PUBLIC_KEY_HEX: &str =
    "09abfe1d3d4251fb7a076850f1a3f6e9f8339ca73ced78f144f09b85214d7e6f";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VeridawC2paAssertion {
    schema_version: String,
    assertion_label: String,
    certificate: SignedCertificateRecord,
}

#[derive(Debug, Serialize)]
struct WasmInfoReport {
    schema_version: &'static str,
    assertion_label: &'static str,
    pinned_authority_key_id: &'static str,
    pinned_authority_public_key: &'static str,
    pinned_pq_authority_key_id: &'static str,
    pinned_pq_authority_public_key: &'static str,
    pq_algorithm: &'static str,
    version: &'static str,
}

#[derive(Debug, Serialize)]
struct StatusIndexReport {
    ok: bool,
    index_sequence: Option<u64>,
    published_at_utc: Option<i64>,
    authority_key_id: Option<String>,
    entry_count: usize,
    pq_algorithm: Option<String>,
    pq_verified: bool,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct RegistryReport {
    ok: bool,
    registry_version: Option<String>,
    published_at_utc: Option<i64>,
    authority_key_id: Option<String>,
    entry_count: usize,
    salt_hex: Option<String>,
    pq_algorithm: Option<String>,
    pq_verified: bool,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct CertificateReport {
    ok: bool,
    verification_mode: &'static str,
    pcm_audio_blake3: Option<String>,
    certificate: Option<SignedCertificateRecord>,
    effective_status: Option<CertificateStatus>,
    revocation_index_sequence: Option<u64>,
    status_reason_code: Option<String>,
    pq_algorithm: Option<String>,
    pq_verified: bool,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct AudioVerificationReport {
    ok: bool,
    verification_mode: &'static str,
    pcm_audio_blake3: Option<String>,
    pcm_format: Option<PcmFormatSummary>,
    has_c2pa_manifest: bool,
    has_veridaw_assertion: bool,
    c2pa_envelope_valid: Option<bool>,
    preexisting_c2pa_generative: bool,
    certificate: Option<SignedCertificateRecord>,
    effective_status: Option<CertificateStatus>,
    revocation_index_sequence: Option<u64>,
    status_reason_code: Option<String>,
    pq_algorithm: Option<String>,
    pq_verified: bool,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct CertificateAudioMatchReport {
    ok: bool,
    verification_mode: &'static str,
    pcm_exact_match: bool,
    pcm_audio_blake3: Option<String>,
    perceptual_similarity: Option<f64>,
    perceptual_match: bool,
    certificate: Option<SignedCertificateRecord>,
    effective_status: Option<CertificateStatus>,
    revocation_index_sequence: Option<u64>,
    status_reason_code: Option<String>,
    pq_algorithm: Option<String>,
    pq_verified: bool,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct BrowserTrackAdvice {
    track_name: String,
    reason: &'static str,
    tip_fr: String,
    tip_en: String,
}

#[derive(Debug, Serialize)]
struct BrowserAlsPreflightReport {
    ok: bool,
    host_daw: &'static str,
    host_version: Option<String>,
    active_track_count: usize,
    active_midi_tracks: u32,
    active_audio_tracks: u32,
    enabled_midi_notes: u64,
    unrolled_midi_events: usize,
    active_plugin_count: usize,
    local_sample_count: usize,
    external_sample_count: usize,
    unfrozen_midi_tracks_estimate: u32,
    detected_stems_count: usize,
    tap_witness_detected: bool,
    backup_count: u32,
    backup_min_pointee_continuity: Option<f64>,
    required_sample_paths: Vec<String>,
    readiness: &'static str,
    message_fr: String,
    message_en: String,
    tracks_to_freeze: Vec<BrowserTrackAdvice>,
    internal_sequencer_tracks: Vec<String>,
    musician_summary_fr: String,
    musician_summary_en: String,
    musician_steps_fr: Vec<String>,
    musician_steps_en: Vec<String>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct BrowserAssetIngestReport {
    ok: bool,
    relative_path: String,
    count: usize,
    duration_seconds: Option<f64>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct BrowserAuditSummary {
    r_global_correlation: f64,
    log_rms_r_global: Option<f64>,
    tap_r_global: Option<f64>,
    midi_onset_correlation: Option<f64>,
    exported_stems_count: u32,
    predicted_profile: &'static str,
    optimal_lag_seconds: f64,
    active_plugins_evaluated: usize,
    class_a_count: u32,
    class_b_count: u32,
    class_b_comp_count: u32,
    class_c_count: u32,
    historical_class_b_count: u32,
    historical_class_b_comp_count: u32,
    historical_class_c_count: u32,
    class_b_comp_track_ratio_bp: u16,
    predicted_craft_designation: &'static str,
    unclassified_plugin_count: usize,
    external_sample_count: usize,
    unrolled_midi_events: usize,
    backup_snapshot_count: u32,
    backup_min_pointee_continuity: Option<f64>,
    matched_local_samples: usize,
    total_local_samples: usize,
    freeze_energy_ratio: f64,
    recorded_energy_ratio: f64,
    imported_energy_ratio: f64,
    stem_split_suspicion_score: Option<f64>,
    pcm_audio_blake3: String,
    reproducible_core_blake3: String,
    duration_seconds: f64,
    registry_version: String,
}

#[derive(Debug, Serialize)]
struct BrowserAirplaneAuditReport {
    ok: bool,
    mode: &'static str,
    summary: Option<BrowserAuditSummary>,
    digest: Option<ForensicDigest>,
    error: Option<String>,
}

fn serialize_json<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|err| format!(r#"{{"ok":false,"error":"serialization failed: {err}"}}"#))
}

fn resolve_expected_pubkey(override_hex: Option<&str>) -> Result<Ed25519PublicKeyHex, String> {
    let trimmed = override_hex.map(str::trim).filter(|s| !s.is_empty());
    let target = trimmed.unwrap_or(PINNED_AUTHORITY_PUBLIC_KEY_HEX);
    Ed25519PublicKeyHex::parse(target).map_err(|err| err.to_string())
}

fn verify_ed25519_strict(
    actual_pk: &Ed25519PublicKeyHex,
    expected_pk: &Ed25519PublicKeyHex,
    message: &[u8],
    sig_hex: &Ed25519SignatureHex,
) -> Result<(), String> {
    if actual_pk != expected_pk {
        return Err("authority_public_key does not match expected pinned public key".to_owned());
    }
    let pk_bytes = actual_pk.to_bytes();
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|err| format!("invalid Ed25519 public key: {err}"))?;
    let sig = Signature::from_bytes(&sig_hex.to_bytes());
    vk.verify_strict(message, &sig)
        .map_err(|err| format!("Ed25519 strict verification failed: {err}"))
}

#[allow(clippy::too_many_arguments)]
fn verify_optional_pq_fields(
    has_any: bool,
    has_complete: bool,
    pq_algorithm: Option<&str>,
    pq_public_key: Option<&SlhDsaPublicKeyHex>,
    pq_signature: Option<&SlhDsaSignatureHex>,
    required_pq_key_id: Option<&str>,
    require_pinned_pq: bool,
    expected_ed25519_pk: &Ed25519PublicKeyHex,
    message: &[u8],
    context: &[u8],
) -> Result<bool, String> {
    if let Some(req_id) = required_pq_key_id {
        if req_id.trim().is_empty() {
            return Err("payload commits to an empty pq_authority_key_id".to_owned());
        }
        if !has_complete {
            return Err("post-quantum downgrade detected: payload commits to pq_authority_key_id but SLH-DSA signature is missing".to_owned());
        }
    }
    if require_pinned_pq
        && expected_ed25519_pk.as_str() == PINNED_AUTHORITY_PUBLIC_KEY_HEX
        && !has_complete
    {
        return Err("post-quantum downgrade detected: pinned production Strate B artifact requires SLH-DSA-SHA2-128s signature".to_owned());
    }
    if !has_any {
        return Ok(false);
    }
    if !has_complete {
        return Err("incomplete hybrid post-quantum signature fields".to_owned());
    }
    let Some(alg) = pq_algorithm else {
        return Err("missing pq_algorithm".to_owned());
    };
    if alg != PQ_ALGORITHM_SLH_DSA_SHA2_128S {
        return Err(format!("unsupported pq_algorithm '{alg}'"));
    }
    let Some(pk_hex) = pq_public_key else {
        return Err("missing pq_authority_public_key".to_owned());
    };
    let Some(sig_hex) = pq_signature else {
        return Err("missing pq_signature".to_owned());
    };
    if expected_ed25519_pk.as_str() == PINNED_AUTHORITY_PUBLIC_KEY_HEX
        && pk_hex.as_str() != PINNED_PQ_AUTHORITY_PUBLIC_KEY_HEX
    {
        return Err("pq_authority_public_key does not match expected pinned PQ key".to_owned());
    }
    let pk = SlhPublicKey::try_from_bytes(pk_hex.to_bytes())
        .map_err(|err| format!("invalid SLH-DSA public key: {err}"))?;
    let sig_bytes = sig_hex.to_bytes();
    if !pk.verify(message, &sig_bytes, context) {
        return Err("SLH-DSA-SHA2-128s strict verification failed".to_owned());
    }
    Ok(true)
}

fn index_entry_matches_cert(entry: &RevocationIndexEntry, cert: &SignedCertificateRecord) -> bool {
    entry.certificate_id == cert.payload.certificate_id
        && entry.tier == cert.payload.tier
        && entry.score_total == cert.payload.score_total
}

fn parse_and_verify_index(
    index_json: &str,
    expected_pk: &Ed25519PublicKeyHex,
) -> Result<StaticRevocationIndex, String> {
    let index: StaticRevocationIndex = serde_json::from_str(index_json)
        .map_err(|err| format!("invalid revocation index JSON: {err}"))?;
    let msg = index
        .payload
        .signing_message_bytes()
        .map_err(|err| err.to_string())?;
    verify_ed25519_strict(
        &index.authority_public_key,
        expected_pk,
        &msg,
        &index.ed25519_signature,
    )?;
    verify_optional_pq_fields(
        index.has_any_pq_field(),
        index.has_complete_pq_signature(),
        index.pq_algorithm.as_deref(),
        index.pq_authority_public_key.as_ref(),
        index.pq_signature.as_ref(),
        index.payload.pq_authority_key_id.as_deref(),
        true,
        expected_pk,
        &msg,
        PQ_CTX_REVOCATION_INDEX_V1,
    )?;
    Ok(index)
}

fn parse_and_verify_registry(
    bytes: &[u8],
    expected_pk: &Ed25519PublicKeyHex,
) -> Result<SignedPluginsRegistry, String> {
    let registry: SignedPluginsRegistry = if bytes.starts_with(REGISTRY_BIN_MAGIC) {
        ciborium::from_reader(Cursor::new(&bytes[REGISTRY_BIN_MAGIC.len()..]))
            .map_err(|err| format!("invalid CBOR registry: {err}"))?
    } else {
        serde_json::from_slice(bytes).map_err(|err| format!("invalid JSON registry: {err}"))?
    };

    let msg = registry
        .payload
        .signing_message_bytes()
        .map_err(|err| err.to_string())?;
    verify_ed25519_strict(
        &registry.authority_public_key,
        expected_pk,
        &msg,
        &registry.ed25519_signature,
    )?;
    verify_optional_pq_fields(
        registry.has_any_pq_field(),
        registry.has_complete_pq_signature(),
        registry.pq_algorithm.as_deref(),
        registry.pq_authority_public_key.as_ref(),
        registry.pq_signature.as_ref(),
        registry.payload.pq_authority_key_id.as_deref(),
        true,
        expected_pk,
        &msg,
        PQ_CTX_REGISTRY_V1,
    )?;
    registry
        .payload
        .salt_bytes()
        .map_err(|err| err.to_string())?;
    Ok(registry)
}

fn resolve_audio_c2pa_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"RIFF") || bytes.starts_with(b"RF64") {
        Some("audio/wav")
    } else if bytes.starts_with(b"fLaC") {
        Some("audio/flac")
    } else {
        None
    }
}

fn evaluate_c2pa_envelope_integrity(reader: &Reader) -> bool {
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
    if matches!(reader.validation_state(), c2pa::ValidationState::Invalid) {
        reader
            .validation_status()
            .is_some_and(|statuses| !statuses.is_empty() && !has_crypto_failure)
    } else {
        !has_crypto_failure
    }
}

fn extract_veridaw_assertion_if_present(
    audio_bytes: &[u8],
    live_pcm_hex: &str,
    expected_pk: &Ed25519PublicKeyHex,
) -> Result<(bool, Option<bool>, Option<SignedCertificateRecord>), String> {
    let Some(mime) = resolve_audio_c2pa_mime(audio_bytes) else {
        return Ok((false, None, None));
    };

    let reader = match Reader::default().with_stream(mime, Cursor::new(audio_bytes)) {
        Ok(r) => r,
        Err(
            C2paError::JumbfNotFound | C2paError::ProvenanceMissing | C2paError::UnsupportedType,
        ) => {
            return Ok((false, None, None));
        }
        Err(err) => return Err(format!("C2PA stream validation error: {err}")),
    };
    let envelope_valid = evaluate_c2pa_envelope_integrity(&reader);

    let Some(manifest) = reader.active_manifest() else {
        return Ok((true, Some(envelope_valid), None));
    };

    let Ok(assertion) = manifest.find_assertion::<VeridawC2paAssertion>(C2PA_AUDIT_ASSERTION_LABEL)
    else {
        return Ok((true, Some(envelope_valid), None));
    };

    if assertion.assertion_label != C2PA_AUDIT_ASSERTION_LABEL {
        return Err("org.veridaw.audit assertion label mismatch".to_owned());
    }

    let cert_msg = assertion
        .certificate
        .payload
        .signing_message_bytes()
        .map_err(|err| err.to_string())?;
    verify_ed25519_strict(
        &assertion.certificate.authority_public_key,
        expected_pk,
        &cert_msg,
        &assertion.certificate.ed25519_signature,
    )?;
    verify_optional_pq_fields(
        assertion.certificate.has_any_pq_field(),
        assertion.certificate.has_complete_pq_signature(),
        assertion.certificate.pq_algorithm.as_deref(),
        assertion.certificate.pq_authority_public_key.as_ref(),
        assertion.certificate.pq_signature.as_ref(),
        assertion.certificate.payload.pq_authority_key_id.as_deref(),
        false,
        expected_pk,
        &cert_msg,
        PQ_CTX_CERTIFICATE_V1,
    )?;

    if assertion.certificate.payload.pcm_audio_blake3.as_str() != live_pcm_hex {
        return Err(format!(
            "PCM audio digest mismatch against embedded certificate: certified {}, decoded {live_pcm_hex}",
            assertion.certificate.payload.pcm_audio_blake3.as_str()
        ));
    }

    Ok((true, Some(envelope_valid), Some(assertion.certificate)))
}

/// Returns compile-time metadata and the pinned `VeriDAW` authority `Ed25519` public key.
#[must_use]
#[wasm_bindgen]
pub fn veridaw_wasm_info_json() -> String {
    serialize_json(&WasmInfoReport {
        schema_version: FORENSIC_SCHEMA_VERSION,
        assertion_label: C2PA_AUDIT_ASSERTION_LABEL,
        pinned_authority_key_id: PINNED_AUTHORITY_KEY_ID,
        pinned_authority_public_key: PINNED_AUTHORITY_PUBLIC_KEY_HEX,
        pinned_pq_authority_key_id: PINNED_PQ_AUTHORITY_KEY_ID,
        pinned_pq_authority_public_key: PINNED_PQ_AUTHORITY_PUBLIC_KEY_HEX,
        pq_algorithm: PQ_ALGORITHM_SLH_DSA_SHA2_128S,
        version: env!("CARGO_PKG_VERSION"),
    })
}

/// Parses and strictly verifies `status_index.signed.json` against the pinned `Ed25519` + optional `SLH-DSA` keys.
#[must_use]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn verify_status_index_json(index_json: &str, expected_pubkey_hex: Option<String>) -> String {
    let result = (|| -> Result<StatusIndexReport, String> {
        let expected_pk = resolve_expected_pubkey(expected_pubkey_hex.as_deref())?;
        let index = parse_and_verify_index(index_json, &expected_pk)?;
        let pq_verified = index.has_complete_pq_signature();
        let pq_algorithm = index.pq_algorithm.clone();
        Ok(StatusIndexReport {
            ok: true,
            index_sequence: Some(index.payload.index_sequence),
            published_at_utc: Some(index.payload.published_at_utc),
            authority_key_id: Some(index.payload.authority_key_id),
            entry_count: index.payload.entries_by_pcm_blake3.len(),
            pq_algorithm,
            pq_verified,
            error: None,
        })
    })();

    match result {
        Ok(report) => serialize_json(&report),
        Err(err) => serialize_json(&StatusIndexReport {
            ok: false,
            index_sequence: None,
            published_at_utc: None,
            authority_key_id: None,
            entry_count: 0,
            pq_algorithm: None,
            pq_verified: false,
            error: Some(err),
        }),
    }
}

/// Parses and strictly verifies Strate B `plugins_registry.bin` (`VDAWREG1` + `CBOR`) or `.json`.
#[must_use]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn verify_registry_bytes(bytes: &[u8], expected_pubkey_hex: Option<String>) -> String {
    let result = (|| -> Result<RegistryReport, String> {
        let expected_pk = resolve_expected_pubkey(expected_pubkey_hex.as_deref())?;
        let registry = parse_and_verify_registry(bytes, &expected_pk)?;
        let pq_verified = registry.has_complete_pq_signature();
        let pq_algorithm = registry.pq_algorithm.clone();
        Ok(RegistryReport {
            ok: true,
            registry_version: Some(registry.payload.registry_version),
            published_at_utc: Some(registry.payload.published_at_utc),
            authority_key_id: Some(registry.payload.authority_key_id),
            entry_count: registry.payload.entries.len(),
            salt_hex: Some(registry.payload.salt_hex),
            pq_algorithm,
            pq_verified,
            error: None,
        })
    })();

    match result {
        Ok(report) => serialize_json(&report),
        Err(err) => serialize_json(&RegistryReport {
            ok: false,
            registry_version: None,
            published_at_utc: None,
            authority_key_id: None,
            entry_count: 0,
            salt_hex: None,
            pq_algorithm: None,
            pq_verified: false,
            error: Some(err),
        }),
    }
}

/// Strictly verifies a standalone [`SignedCertificateRecord`] JSON document and checks it against
/// an optional verified `status_index.signed.json`.
#[must_use]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn verify_certificate_json(
    cert_json: &str,
    status_index_json: Option<String>,
    expected_pubkey_hex: Option<String>,
) -> String {
    let result = (|| -> Result<CertificateReport, String> {
        let expected_pk = resolve_expected_pubkey(expected_pubkey_hex.as_deref())?;
        let cert: SignedCertificateRecord = serde_json::from_str(cert_json)
            .map_err(|err| format!("invalid certificate JSON: {err}"))?;
        let msg = cert
            .payload
            .signing_message_bytes()
            .map_err(|err| err.to_string())?;
        verify_ed25519_strict(
            &cert.authority_public_key,
            &expected_pk,
            &msg,
            &cert.ed25519_signature,
        )?;
        let cert_pq_verified = if cert.has_any_pq_field() {
            verify_optional_pq_fields(
                cert.has_any_pq_field(),
                cert.has_complete_pq_signature(),
                cert.pq_algorithm.as_deref(),
                cert.pq_authority_public_key.as_ref(),
                cert.pq_signature.as_ref(),
                cert.payload.pq_authority_key_id.as_deref(),
                false,
                &expected_pk,
                &msg,
                PQ_CTX_CERTIFICATE_V1,
            )?
        } else {
            false
        };
        let mut pq_algorithm = cert.pq_algorithm.clone();
        let mut pq_verified = cert_pq_verified;
        let mut attested_by_pq_index = false;

        let mut effective_status = cert.payload.status;
        let mut revocation_index_sequence = None;
        let mut status_reason_code = None;

        if let Some(raw_idx) = status_index_json
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let index = parse_and_verify_index(raw_idx, &expected_pk)?;
            revocation_index_sequence = Some(index.payload.index_sequence);
            if let Some(entry) = index
                .payload
                .entries_by_pcm_blake3
                .get(&cert.payload.pcm_audio_blake3)
            {
                effective_status = entry.status;
                status_reason_code = Some(entry.status_reason_code.clone());
                if index.has_complete_pq_signature() && index_entry_matches_cert(entry, &cert) {
                    attested_by_pq_index = true;
                    if !pq_verified {
                        pq_verified = true;
                        pq_algorithm.clone_from(&index.pq_algorithm);
                    }
                }
            }
        }
        if cert.payload.pq_authority_key_id.is_some()
            && !cert_pq_verified
            && !attested_by_pq_index
        {
            return Err("post-quantum downgrade detected: certificate commits to pq_authority_key_id and is not attested by a matching entry in a PQ-signed status index".to_owned());
        }

        let pcm_hex = cert.payload.pcm_audio_blake3.as_str().to_owned();
        Ok(CertificateReport {
            ok: true,
            verification_mode: "certificate_json",
            pcm_audio_blake3: Some(pcm_hex),
            certificate: Some(cert),
            effective_status: Some(effective_status),
            revocation_index_sequence,
            status_reason_code,
            pq_algorithm,
            pq_verified,
            error: None,
        })
    })();

    match result {
        Ok(report) => serialize_json(&report),
        Err(err) => serialize_json(&CertificateReport {
            ok: false,
            verification_mode: "certificate_json",
            pcm_audio_blake3: None,
            certificate: None,
            effective_status: None,
            revocation_index_sequence: None,
            status_reason_code: None,
            pq_algorithm: None,
            pq_verified: false,
            error: Some(err),
        }),
    }
}

/// Decodes lossless `WAV`/`FLAC`/`AIFF` audio entirely in browser RAM, computes metadata-invariant
/// `pcm_audio_blake3`, verifies any embedded `C2PA` `org.veridaw.audit` assertion via `Ed25519` + optional `SLH-DSA`,
/// and checks an optional verified `status_index.signed.json`.
#[must_use]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn verify_audio_bytes(
    audio_bytes: &[u8],
    status_index_json: Option<String>,
    expected_pubkey_hex: Option<String>,
) -> String {
    let result = (|| -> Result<AudioVerificationReport, String> {
        let expected_pk = resolve_expected_pubkey(expected_pubkey_hex.as_deref())?;
        let (pcm_format, pcm_blake3) =
            compute_pcm_audio_blake3_only(audio_bytes, AudioContainerHint::Auto)
                .map_err(|err| err.to_string())?;
        let pcm_hex = pcm_blake3.as_str().to_owned();

        let (has_c2pa_manifest, c2pa_envelope_valid, embedded_cert) =
            extract_veridaw_assertion_if_present(audio_bytes, &pcm_hex, &expected_pk)?;
        let c2pa_probe = probe_c2pa_stream(audio_bytes, AudioContainerHint::Auto)
            .map_err(|err| err.to_string())?;

        let mut effective_status = embedded_cert.as_ref().map(|c| c.payload.status);
        let mut revocation_index_sequence = None;
        let mut status_reason_code = None;
        let mut pq_verified = embedded_cert
            .as_ref()
            .is_some_and(SignedCertificateRecord::has_complete_pq_signature);
        let mut pq_algorithm = embedded_cert.as_ref().and_then(|c| c.pq_algorithm.clone());

        if let Some(raw_idx) = status_index_json
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let index = parse_and_verify_index(raw_idx, &expected_pk)?;
            revocation_index_sequence = Some(index.payload.index_sequence);
            if let Some(entry) = index.payload.entries_by_pcm_blake3.get(&pcm_blake3) {
                effective_status = Some(entry.status);
                status_reason_code = Some(entry.status_reason_code.clone());
                let cert_matches = embedded_cert
                    .as_ref()
                    .is_none_or(|c| index_entry_matches_cert(entry, c));
                if index.has_complete_pq_signature() && cert_matches && !pq_verified {
                    pq_verified = true;
                    pq_algorithm.clone_from(&index.pq_algorithm);
                }
            }
        }

        let has_veridaw_assertion = embedded_cert.is_some();
        let verification_mode = match (has_veridaw_assertion, status_reason_code.is_some()) {
            (true, _) => "c2pa_and_pcm_index",
            (false, true) => "pcm_revocation_index_only",
            (false, false) => "pcm_hash_unindexed",
        };

        Ok(AudioVerificationReport {
            ok: true,
            verification_mode,
            pcm_audio_blake3: Some(pcm_hex),
            pcm_format: Some(pcm_format),
            has_c2pa_manifest: has_c2pa_manifest || c2pa_probe.has_c2pa_manifest,
            has_veridaw_assertion,
            c2pa_envelope_valid,
            preexisting_c2pa_generative: c2pa_probe.generative_ai_detected,
            certificate: embedded_cert,
            effective_status,
            revocation_index_sequence,
            status_reason_code,
            pq_algorithm,
            pq_verified,
            error: None,
        })
    })();

    match result {
        Ok(report) => serialize_json(&report),
        Err(err) => serialize_json(&AudioVerificationReport {
            ok: false,
            verification_mode: "error",
            pcm_audio_blake3: None,
            pcm_format: None,
            has_c2pa_manifest: false,
            has_veridaw_assertion: false,
            c2pa_envelope_valid: None,
            preexisting_c2pa_generative: false,
            certificate: None,
            effective_status: None,
            revocation_index_sequence: None,
            status_reason_code: None,
            pq_algorithm: None,
            pq_verified: false,
            error: Some(err),
        }),
    }
}

/// Verifies an `Ed25519` (+ optional `SLH-DSA`) certificate and matches an audio file
/// against it via exact `pcm_audio_blake3` or lossy-resilient `perceptual_fingerprint`.
#[must_use]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value, clippy::too_many_lines)]
pub fn verify_audio_against_certificate_json(
    audio_bytes: &[u8],
    cert_json: &str,
    status_index_json: Option<String>,
    expected_pubkey_hex: Option<String>,
) -> String {
    let result = (|| -> Result<CertificateAudioMatchReport, String> {
        let expected_pk = resolve_expected_pubkey(expected_pubkey_hex.as_deref())?;
        let cert: SignedCertificateRecord = serde_json::from_str(cert_json)
            .map_err(|err| format!("invalid certificate JSON: {err}"))?;
        let msg = cert
            .payload
            .signing_message_bytes()
            .map_err(|err| err.to_string())?;
        verify_ed25519_strict(
            &cert.authority_public_key,
            &expected_pk,
            &msg,
            &cert.ed25519_signature,
        )?;
        let cert_pq_verified = if cert.has_any_pq_field() {
            verify_optional_pq_fields(
                cert.has_any_pq_field(),
                cert.has_complete_pq_signature(),
                cert.pq_algorithm.as_deref(),
                cert.pq_authority_public_key.as_ref(),
                cert.pq_signature.as_ref(),
                cert.payload.pq_authority_key_id.as_deref(),
                false,
                &expected_pk,
                &msg,
                PQ_CTX_CERTIFICATE_V1,
            )?
        } else {
            false
        };
        let mut pq_verified = cert_pq_verified;
        let mut pq_algorithm = cert.pq_algorithm.clone();
        let mut attested_by_pq_index = false;

        let mut effective_status = cert.payload.status;
        let mut revocation_index_sequence = None;
        let mut status_reason_code = None;
        if let Some(raw_idx) = status_index_json
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let index = parse_and_verify_index(raw_idx, &expected_pk)?;
            revocation_index_sequence = Some(index.payload.index_sequence);
            if let Some(entry) = index
                .payload
                .entries_by_pcm_blake3
                .get(&cert.payload.pcm_audio_blake3)
            {
                effective_status = entry.status;
                status_reason_code = Some(entry.status_reason_code.clone());
                if index.has_complete_pq_signature() && index_entry_matches_cert(entry, &cert) {
                    attested_by_pq_index = true;
                    if !pq_verified {
                        pq_verified = true;
                        pq_algorithm.clone_from(&index.pq_algorithm);
                    }
                }
            }
        }
        if cert.payload.pq_authority_key_id.is_some()
            && !cert_pq_verified
            && !attested_by_pq_index
        {
            return Err("post-quantum downgrade detected: certificate commits to pq_authority_key_id and is not attested by a matching entry in a PQ-signed status index".to_owned());
        }

        let decoded = decode_audio_bytes(audio_bytes, AudioContainerHint::Auto)
            .map_err(|err| err.to_string())?;
        let live_pcm_hex = decoded.pcm_audio_blake3.as_str().to_owned();
        let pcm_exact_match = decoded.pcm_audio_blake3 == cert.payload.pcm_audio_blake3;

        let (verification_mode, perceptual_similarity, perceptual_match) = if pcm_exact_match {
            ("exact_pcm_match", Some(1.0), true)
        } else if let Some(cert_fp) = &cert.payload.perceptual_fingerprint {
            let live_fp =
                compute_perceptual_fingerprint(&decoded).map_err(|err| err.to_string())?;
            let sim = compare_perceptual_fingerprints(&live_fp, cert_fp)
                .map_err(|err| err.to_string())?;
            let matched = sim >= 0.80;
            (
                if matched {
                    "perceptual_fingerprint_match"
                } else {
                    "mismatch"
                },
                Some(sim),
                matched,
            )
        } else {
            ("pcm_mismatch_no_perceptual_fp", None, false)
        };

        Ok(CertificateAudioMatchReport {
            ok: true,
            verification_mode,
            pcm_exact_match,
            pcm_audio_blake3: Some(live_pcm_hex),
            perceptual_similarity,
            perceptual_match,
            certificate: Some(cert),
            effective_status: Some(effective_status),
            revocation_index_sequence,
            status_reason_code,
            pq_algorithm,
            pq_verified,
            error: None,
        })
    })();

    match result {
        Ok(report) => serialize_json(&report),
        Err(err) => serialize_json(&CertificateAudioMatchReport {
            ok: false,
            verification_mode: "error",
            pcm_exact_match: false,
            pcm_audio_blake3: None,
            perceptual_similarity: None,
            perceptual_match: false,
            certificate: None,
            effective_status: None,
            revocation_index_sequence: None,
            status_reason_code: None,
            pq_algorithm: None,
            pq_verified: false,
            error: Some(err),
        }),
    }
}

fn count_active_tracks(session: &forensic_types::NormalizedSession) -> (u32, u32, u32, u32) {
    let mut midi = 0_u32;
    let mut audio = 0_u32;
    let mut ret = 0_u32;
    let mut grp = 0_u32;
    for tr in &session.active_tracks {
        if tr.speaker_enabled && tr.routed_to_main_bus && tr.volume_linear > 0.0 {
            match tr.kind {
                TrackKind::Midi => midi = midi.saturating_add(1),
                TrackKind::Audio => audio = audio.saturating_add(1),
                TrackKind::Return => ret = ret.saturating_add(1),
                TrackKind::Group => grp = grp.saturating_add(1),
                TrackKind::MasterOrMain => {}
            }
        }
    }
    (midi, audio, ret, grp)
}

fn browser_extractor_sha256() -> Sha256Hex {
    let mut hasher = Sha256::new();
    hasher.update(b"veridaw-wasm-verifier\0");
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b"\0");
    hasher.update(FORENSIC_SCHEMA_VERSION.as_bytes());
    Sha256Hex::from_bytes(hasher.finalize().into())
}

fn collect_browser_tracks_to_freeze(
    parsed: &LocalParsedProject,
) -> (Vec<BrowserTrackAdvice>, Vec<String>) {
    let mut tracks_to_freeze = Vec::new();
    let mut internal_sequencer_tracks = Vec::new();
    for tr in &parsed.local_track_diagnostics {
        if tr.kind != TrackKind::Midi
            || !tr.speaker_enabled
            || !tr.routed_to_main_bus
            || tr.is_frozen
        {
            continue;
        }
        if tr.midi_clip_count == 0 && tr.has_external_plugin {
            internal_sequencer_tracks.push(tr.track_name.clone());
            tracks_to_freeze.push(BrowserTrackAdvice {
                track_name: tr.track_name.clone(),
                reason: "internal_sequencer_no_clips",
                tip_fr: "Séquenceur interne sans clip MIDI en timeline : éligible à la Preuve Structurelle DAW (ARGENT) sans manipulation, ou joignez des stems exportés / un témoin VeriDAW Tap pour viser l'OR.".to_owned(),
                tip_en: "Internal sequencer (no MIDI timeline clips): eligible for Structural DAW Proof (SILVER) with no setup, or attach exported stems / VeriDAW Tap for GOLD.".to_owned(),
            });
        } else if tr.midi_clip_count > 0 && tr.active_device_count > 0 {
            tracks_to_freeze.push(BrowserTrackAdvice {
                track_name: tr.track_name.clone(),
                reason: "unfrozen_midi_synth",
                tip_fr: "Piste synthé/VST MIDI : aucune manipulation requise pour l'ARGENT Structurel ; joignez un dossier de stems ou un témoin VeriDAW Tap pour viser l'OR acoustique.".to_owned(),
                tip_en: "MIDI/VST synth track: zero setup needed for Structural SILVER; attach an exported stems folder or VeriDAW Tap witness for acoustic GOLD.".to_owned(),
            });
        }
    }
    (tracks_to_freeze, internal_sequencer_tracks)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn classify_browser_preflight(
    active_midi: u32,
    active_audio: u32,
    local_count: usize,
    ext_count: usize,
    backup_count: u32,
    unfrozen_est: u32,
    required_sample_count: usize,
    has_tracks_to_freeze: bool,
    internal_sequencer_tracks: &[String],
    detected_stems_count: usize,
    tap_witness_detected: bool,
) -> (
    &'static str,
    String,
    String,
    String,
    String,
    Vec<String>,
    Vec<String>,
) {
    let total_active_tracks = active_midi.saturating_add(active_audio).max(1);
    let dominant_unfrozen_synths = has_tracks_to_freeze
        && unfrozen_est >= 2
        && u64::from(unfrozen_est) * 100 >= u64::from(total_active_tracks) * 35;
    if tap_witness_detected && detected_stems_count < 2 {
        let msg_fr = "Témoin VeriDAW Tap (.vdawtap) détecté — prêt pour la certification OR 0-clic sans manipulation !".to_owned();
        let msg_en = "VeriDAW Tap witness (.vdawtap) detected — ready for 0-click GOLD certification with zero manipulation!".to_owned();
        (
            "READY_TAP_GOLD",
            msg_fr.clone(),
            msg_en.clone(),
            msg_fr,
            msg_en,
            vec![
                "Cliquez simplement sur « Analyser mon morceau » : votre témoin Master Bus suffit.".to_owned(),
            ],
            vec![
                "Click \"Analyze my track\" directly: your Master Bus witness covers all synth and Return tracks.".to_owned(),
            ],
        )
    } else if detected_stems_count >= 2 {
        let msg_fr = format!(
            "{detected_stems_count} stems exportés détectés — prêt pour la certification OR directe, zéro manipulation dans Ableton !"
        );
        let msg_en = format!(
            "{detected_stems_count} exported stems detected — ready for direct GOLD certification with zero manipulation in Ableton!"
        );
        (
            "READY_STEMS_GOLD",
            msg_fr.clone(),
            msg_en.clone(),
            msg_fr,
            msg_en,
            vec![
                "Cliquez directement sur « Analyser mon morceau » : vos pistes et pistes Return seront vérifiées telles quelles.".to_owned(),
            ],
            vec![
                "Click \"Analyze my track\" directly: your track and return stems will be verified as-is.".to_owned(),
            ],
        )
    } else if !internal_sequencer_tracks.is_empty()
        || dominant_unfrozen_synths
        || (active_midi > active_audio.saturating_mul(2) && local_count < active_midi as usize)
    {
        let summary_fr = format!(
            "Projet Ableton prêt ({unfrozen_est} piste(s) synthé/MIDI) — certification Structurelle (Preuve de Composition DAW / ARGENT) immédiate sans aucune manipulation dans Ableton."
        );
        let summary_en = format!(
            "Ableton project ready ({unfrozen_est} MIDI/synth track(s)) — immediate Structural DAW Composition Proof (SILVER) with zero manipulation in Ableton."
        );
        let steps_fr = vec![
            "Aucune manipulation requise dans Ableton Live : cliquez directement sur « Analyser mon morceau » pour obtenir votre Preuve Structurelle DAW (ARGENT / BRONZE).".to_owned(),
            "Optionnel pour viser l'OR acoustique : incluez un sous-dossier stems/ dans le dossier sélectionné.".to_owned(),
        ];
        let steps_en = vec![
            "Zero manipulation required in Ableton Live: click \"Analyze my track\" right away for an immediate Structural DAW Proof (SILVER / BRONZE).".to_owned(),
            "Optional to qualify for acoustic GOLD: include a stems/ subfolder inside your selected project directory.".to_owned(),
        ];
        (
            "READY_STRUCTURAL_DAW",
            summary_fr.clone(),
            summary_en.clone(),
            summary_fr,
            summary_en,
            steps_fr,
            steps_en,
        )
    } else if ext_count > 0 {
        let msg_fr = format!(
            "{ext_count} fichier(s) audio externe(s) détecté(s) : faites Fichier → Tout rassembler et sauvegarder dans Ableton Live (ou utilisez l'outil bureau) si ces pistes sont centrales."
        );
        let msg_en = format!(
            "{ext_count} external audio file(s) found: use File → Collect All and Save in Ableton Live (or the desktop tool) if these tracks carry the song."
        );
        (
            "EXTERNAL_SAMPLES_NOTE",
            msg_fr.clone(),
            msg_en.clone(),
            msg_fr,
            msg_en,
            vec!["Vous pouvez déjà lancer l'analyse, ou utiliser Tout rassembler et sauvegarder dans Ableton.".to_owned()],
            vec!["You can run the analysis now, or use Collect All and Save in Ableton Live.".to_owned()],
        )
    } else if backup_count < 3 {
        let msg_fr = format!(
            "Projet lu ({local_count} pistes/clips audio, {backup_count} sauvegarde(s)). Sélectionnez le dossier complet avec le dossier Backup/ pour viser OR ou ARGENT."
        );
        let msg_en = format!(
            "Project loaded ({local_count} audio clips, {backup_count} backup(s)). Select the full folder including Backup/ to qualify for GOLD or SILVER."
        );
        (
            "FEW_BACKUPS_NOTE",
            msg_fr.clone(),
            msg_en.clone(),
            msg_fr,
            msg_en,
            vec![
                "Sélectionnez le dossier racine complet contenant Backup/ et Samples/.".to_owned(),
            ],
            vec!["Select the full project folder containing Backup/ and Samples/.".to_owned()],
        )
    } else {
        let msg_fr = format!(
            "Projet complet prêt ! ({backup_count} sauvegardes automatiques, {required_sample_count} fichier(s) audio prêts) — cliquez sur Analyser mon morceau."
        );
        let msg_en = format!(
            "Full project ready! ({backup_count} backups, {required_sample_count} audio file(s) matched) — click Analyze my track."
        );
        (
            "READY_DIRECT",
            msg_fr.clone(),
            msg_en.clone(),
            msg_fr,
            msg_en,
            vec![
                "Cliquez sur « Analyser mon morceau » — Ableton Live n'est jamais touché."
                    .to_owned(),
            ],
            vec!["Click \"Analyze my track\" — Ableton Live is never touched.".to_owned()],
        )
    }
}

fn build_preflight_report_from_parsed(
    parsed: &LocalParsedProject,
    detected_stems_count: usize,
    tap_witness_detected: bool,
) -> BrowserAlsPreflightReport {
    let (active_midi, active_audio, _, _) = count_active_tracks(&parsed.session);
    let ext_count = parsed.external_sample_refs.len();
    let local_count = parsed.local_sample_assets.len();
    let unrolled_events = parsed.session.local_midi_activity.len();

    let mut required_set = BTreeSet::new();
    let mut unique_freeze_paths = BTreeSet::new();
    for asset in &parsed.local_sample_assets {
        required_set.insert(asset.sanitized_rel_path.clone());
        if asset.category == SampleCategory::ProcessedFreeze {
            unique_freeze_paths.insert(asset.sanitized_rel_path.clone());
        }
    }
    let required_sample_paths: Vec<String> = required_set.into_iter().collect();
    let (tracks_to_freeze, internal_sequencer_tracks) = collect_browser_tracks_to_freeze(parsed);

    let freeze_count = u32::try_from(unique_freeze_paths.len()).unwrap_or(u32::MAX);
    let unfrozen_est = if tracks_to_freeze.is_empty() {
        active_midi.saturating_sub(freeze_count)
    } else {
        u32::try_from(tracks_to_freeze.len()).unwrap_or(u32::MAX)
    };
    let backup_count =
        u32::try_from(parsed.session.backup_chronology.len().saturating_sub(1)).unwrap_or(u32::MAX);
    let backup_min_pointee_continuity = parsed
        .session
        .backup_chronology
        .iter()
        .filter_map(|s| s.pointee_id_continuity_ratio)
        .reduce(f64::min);

    let (
        readiness,
        message_fr,
        message_en,
        musician_summary_fr,
        musician_summary_en,
        musician_steps_fr,
        musician_steps_en,
    ) = classify_browser_preflight(
        active_midi,
        active_audio,
        local_count,
        ext_count,
        backup_count,
        unfrozen_est,
        required_sample_paths.len(),
        !tracks_to_freeze.is_empty(),
        &internal_sequencer_tracks,
        detected_stems_count,
        tap_witness_detected,
    );

    BrowserAlsPreflightReport {
        ok: true,
        host_daw: "Ableton Live",
        host_version: Some(parsed.session.host_metadata.display_version()),
        active_track_count: parsed.session.active_tracks.len(),
        active_midi_tracks: active_midi,
        active_audio_tracks: active_audio,
        enabled_midi_notes: parsed.session.midi_biometrics.total_enabled_notes,
        unrolled_midi_events: unrolled_events,
        active_plugin_count: parsed.session.active_plugins.len(),
        local_sample_count: local_count,
        external_sample_count: ext_count,
        unfrozen_midi_tracks_estimate: unfrozen_est,
        detected_stems_count,
        tap_witness_detected,
        backup_count,
        backup_min_pointee_continuity,
        required_sample_paths,
        readiness,
        message_fr,
        message_en,
        tracks_to_freeze,
        internal_sequencer_tracks,
        musician_summary_fr,
        musician_summary_en,
        musician_steps_fr,
        musician_steps_en,
        error: None,
    }
}

/// Runs fast (< 1 s) browser-RAM Ableton `.als` preflight with zero filesystem or network access.
#[must_use]
#[wasm_bindgen]
pub fn preflight_ableton_als_bytes(als_bytes: &[u8]) -> String {
    let result = (|| -> Result<BrowserAlsPreflightReport, String> {
        let source = InMemoryProjectSource::new();
        let parsed = parse_project_local(als_bytes, 0, &[], &source).map_err(|e| e.to_string())?;
        Ok(build_preflight_report_from_parsed(&parsed, 0, false))
    })();

    match result {
        Ok(report) => serialize_json(&report),
        Err(err) => serialize_json(&BrowserAlsPreflightReport {
            ok: false,
            host_daw: "Ableton Live",
            host_version: None,
            active_track_count: 0,
            active_midi_tracks: 0,
            active_audio_tracks: 0,
            enabled_midi_notes: 0,
            unrolled_midi_events: 0,
            active_plugin_count: 0,
            local_sample_count: 0,
            external_sample_count: 0,
            unfrozen_midi_tracks_estimate: 0,
            detected_stems_count: 0,
            tap_witness_detected: false,
            backup_count: 0,
            backup_min_pointee_continuity: None,
            required_sample_paths: Vec::new(),
            readiness: "ERROR",
            message_fr: format!("Impossible d'analyser le fichier .als : {err}"),
            message_en: format!("Unable to parse .als project: {err}"),
            tracks_to_freeze: Vec::new(),
            internal_sequencer_tracks: Vec::new(),
            musician_summary_fr: format!("Impossible de lire ce fichier projet : {err}"),
            musician_summary_en: format!("Unable to read this project file: {err}"),
            musician_steps_fr: Vec::new(),
            musician_steps_en: Vec::new(),
            error: Some(err),
        }),
    }
}

fn classify_session_plugins_browser(
    session: &forensic_types::NormalizedSession,
    registry: &SignedPluginsRegistry,
) -> Result<(PluginClassificationSummary, Vec<String>), String> {
    let salt = registry.payload.salt_bytes().map_err(|e| e.to_string())?;
    let mut class_a = 0_u32;
    let mut class_b = 0_u32;
    let mut class_b_comp = 0_u32;
    let mut class_c = 0_u32;
    let mut class_b_hashes = BTreeSet::<Blake3Hex>::new();
    let mut class_b_comp_hashes = BTreeSet::<Blake3Hex>::new();
    let mut comp_tracks = BTreeSet::<u32>::new();
    let mut unclassified = BTreeSet::<String>::new();

    for sig in &session.active_plugins {
        match registry
            .payload
            .lookup_canonical_uid(&sig.canonical_uid)
            .map_err(|e| e.to_string())?
        {
            Some(PluginClass::ClassA) => class_a = class_a.saturating_add(1),
            Some(PluginClass::ClassB) => {
                class_b = class_b.saturating_add(1);
                class_b_hashes.insert(compute_salted_plugin_hash(&salt, &sig.canonical_uid));
            }
            Some(PluginClass::ClassBComp) => {
                class_b_comp = class_b_comp.saturating_add(1);
                comp_tracks.insert(sig.track_index);
                class_b_comp_hashes.insert(compute_salted_plugin_hash(&salt, &sig.canonical_uid));
            }
            Some(PluginClass::ClassC) => class_c = class_c.saturating_add(1),
            None => {
                unclassified.insert(sig.canonical_uid.clone());
            }
        }
    }

    let mut hist_b = 0_u32;
    let mut hist_b_comp = 0_u32;
    let mut hist_c = 0_u32;
    for uid in &session.historical_and_aux_plugin_uids {
        match registry
            .payload
            .lookup_canonical_uid(uid)
            .map_err(|e| e.to_string())?
        {
            Some(PluginClass::ClassB) => hist_b = hist_b.saturating_add(1),
            Some(PluginClass::ClassBComp) => hist_b_comp = hist_b_comp.saturating_add(1),
            Some(PluginClass::ClassC) => hist_c = hist_c.saturating_add(1),
            Some(PluginClass::ClassA) | None => {}
        }
    }

    let active_midi_count = session
        .active_tracks
        .iter()
        .filter(|t| {
            t.kind == TrackKind::Midi
                && t.speaker_enabled
                && t.routed_to_main_bus
                && t.volume_linear > 0.0
        })
        .count();
    let class_b_comp_track_ratio_bp = if comp_tracks.is_empty() {
        0
    } else {
        let denom = active_midi_count.max(1);
        u16::try_from((comp_tracks.len().saturating_mul(10_000) / denom).min(10_000))
            .unwrap_or(10_000)
    };

    Ok((
        PluginClassificationSummary {
            class_a_count: class_a,
            class_b_count: class_b,
            class_c_count: class_c,
            class_b_salted_hashes: class_b_hashes.into_iter().collect(),
            class_b_comp_count: class_b_comp,
            class_b_comp_salted_hashes: class_b_comp_hashes.into_iter().collect(),
            historical_class_b_count: hist_b,
            historical_class_b_comp_count: hist_b_comp,
            historical_class_c_count: hist_c,
            class_b_comp_track_ratio_bp,
        },
        unclassified.into_iter().collect(),
    ))
}

#[derive(Debug, Default)]
struct BrowserSampleSummary {
    valid_bwf_recorded_count: u32,
    preexisting_c2pa_generative_detected: bool,
    recorded_energy_ratio: f64,
    freeze_energy_ratio: f64,
    imported_energy_ratio: f64,
    long_entries: Vec<LongSampleSpectralEntry>,
    matched_local_samples: usize,
    total_local_samples: usize,
}

#[derive(Debug, Clone)]
struct CachedBrowserSample {
    mono_samples: Vec<f64>,
    sample_rate_hz: u32,
    duration_seconds: f64,
    rms_sq: f64,
    valid_bwf_recorded: bool,
    long_entry: Option<LongSampleSpectralEntry>,
}

#[derive(Debug, Clone)]
struct CachedBrowserStem {
    relative_path_lower: String,
    mono_samples: Vec<f64>,
    sample_rate_hz: u32,
    duration_seconds: f64,
    rms_sq: f64,
    long_entry: Option<LongSampleSpectralEntry>,
}

const MAX_BROWSER_BACKUPS: usize = 256;
const MAX_BROWSER_BACKUP_BYTES: usize = 33_554_432;
const MAX_BROWSER_AMXD_BYTES: usize = 16_777_216;
const MAX_BROWSER_SAMPLES: usize = 512;
const MAX_BROWSER_STEMS: usize = 64;
const MAX_BROWSER_SAMPLE_BYTES: usize = 268_435_456;

#[allow(clippy::too_many_arguments)]
fn build_browser_structural_indicators(
    session: &forensic_types::NormalizedSession,
    samples: &BrowserSampleSummary,
    stem_split_forensics: Option<StemSplitForensics>,
    exported_stems_count: u32,
    midi_onset_correlation: Option<f64>,
    tap_witness_present: bool,
    tap_playhead_continuity_ratio: Option<f64>,
    tap_witness_blake3: Option<Blake3Hex>,
) -> StructuralIndicators {
    let backup_snapshots_only =
        &session.backup_chronology[..session.backup_chronology.len().saturating_sub(1)];
    let backup_snapshot_count = u32::try_from(backup_snapshots_only.len()).unwrap_or(u32::MAX);
    let distinct_ts: BTreeSet<i64> = backup_snapshots_only
        .iter()
        .map(|s| s.snapshot_timestamp_utc)
        .collect();
    let backup_distinct_timestamps_count = u32::try_from(distinct_ts.len()).unwrap_or(u32::MAX);
    let backup_min_pointee_continuity = session
        .backup_chronology
        .iter()
        .filter_map(|s| s.pointee_id_continuity_ratio)
        .reduce(f64::min);
    let backup_non_monotonic_steps = u32::try_from(
        session
            .backup_chronology
            .iter()
            .filter(|snap| snap.is_non_monotonic_step)
            .count(),
    )
    .unwrap_or(u32::MAX);
    let backup_span_seconds = if backup_snapshot_count >= 1
        && let (Some(first), Some(last)) = (
            session.backup_chronology.first(),
            session.backup_chronology.last(),
        ) {
        last.snapshot_timestamp_utc
            .saturating_sub(first.snapshot_timestamp_utc)
            .max(0)
    } else {
        0
    };

    let backup_max_single_step_note_surge_ratio = if backup_snapshot_count >= 2 {
        let final_notes = session
            .backup_chronology
            .last()
            .map_or(0, |s| s.midi_note_events_count);
        if final_notes >= 120 {
            let max_delta = session
                .backup_chronology
                .iter()
                .skip(1)
                .filter_map(|s| u64::try_from(s.midi_note_events_delta).ok())
                .max()
                .unwrap_or(0);
            #[allow(clippy::cast_precision_loss)]
            Some(((max_delta as f64) / (final_notes as f64)).clamp(0.0, 1.0))
        } else {
            None
        }
    } else {
        None
    };

    let (active_midi, active_audio, active_return, active_group) = count_active_tracks(session);
    let mut total_env = 0_u64;
    let mut total_pts = 0_u64;
    let mut take_lanes = 0_u32;
    for tr in &session.active_tracks {
        total_env = total_env.saturating_add(u64::from(tr.automation_envelope_count));
        total_pts = total_pts.saturating_add(tr.automation_point_count);
        take_lanes = take_lanes.saturating_add(tr.take_lane_count);
    }

    StructuralIndicators {
        topology_valid: session.topology.is_valid,
        topology_anomaly_count: u32::try_from(session.topology.anomalies.len()).unwrap_or(u32::MAX),
        next_pointee_id: session.topology.next_pointee_id,
        backup_snapshot_count,
        backup_distinct_timestamps_count,
        backup_non_monotonic_steps,
        backup_span_seconds,
        active_midi_tracks: active_midi,
        active_audio_tracks: active_audio,
        active_return_tracks: active_return,
        active_group_tracks: active_group,
        total_automation_envelopes: total_env,
        total_automation_points: total_pts,
        midi_biometrics: session.midi_biometrics.clone(),
        recorded_energy_ratio: samples.recorded_energy_ratio,
        freeze_energy_ratio: samples.freeze_energy_ratio,
        imported_energy_ratio: samples.imported_energy_ratio,
        valid_bwf_recorded_count: samples.valid_bwf_recorded_count,
        take_lanes_total_count: take_lanes,
        long_samples_over_8s_count: u32::try_from(samples.long_entries.len()).unwrap_or(u32::MAX),
        preexisting_c2pa_generative_detected: samples.preexisting_c2pa_generative_detected,
        backup_min_pointee_continuity,
        stem_split_forensics,
        backup_max_single_step_note_surge_ratio,
        exported_stems_count,
        midi_onset_correlation,
        tap_witness_present,
        tap_playhead_continuity_ratio,
        tap_witness_blake3,
    }
}

fn resolve_unix_ts(ts_sec: Option<f64>) -> i64 {
    #[allow(clippy::cast_possible_truncation)]
    ts_sec
        .filter(|v| v.is_finite() && *v > 0.0)
        .map_or(1_764_600_000_i64, |v| v.floor() as i64)
}

struct BrowserAuditInput<'a> {
    als_bytes: &'a [u8],
    main_mtime_utc: i64,
    backups: &'a [BackupFileInput],
    amxd_source: &'a InMemoryProjectSource,
    sample_assets: &'a HashMap<String, CachedBrowserSample>,
    stem_assets: &'a [CachedBrowserStem],
    tap_witness: Option<&'a MasterTapWitness>,
    tap_witness_blake3: Option<&'a Blake3Hex>,
    master_bytes: &'a [u8],
    registry_bytes: &'a [u8],
    audit_timestamp_utc: Option<f64>,
}

fn collect_browser_clip_assets<'a>(
    parsed: &'a LocalParsedProject,
    sample_assets: &'a HashMap<String, CachedBrowserSample>,
) -> (Vec<ArrangementAudioClip<'a>>, BrowserSampleSummary) {
    let mut clips = Vec::new();
    let mut long_entries = Vec::new();
    let mut seen_long_ids = BTreeSet::new();
    let mut bwf_recorded_seen = BTreeSet::new();
    let mut preexisting_c2pa_generative_detected = false;
    let mut rec_energy = 0.0_f64;
    let mut frz_energy = 0.0_f64;
    let mut imp_energy = 0.0_f64;
    let mut oth_energy = 0.0_f64;
    let mut matched_local_samples = 0_usize;

    for asset in &parsed.local_sample_assets {
        let key = asset.sanitized_rel_path.to_ascii_lowercase();
        let Some(cached) = sample_assets.get(&key) else {
            continue;
        };
        matched_local_samples = matched_local_samples.saturating_add(1);
        if cached.valid_bwf_recorded {
            bwf_recorded_seen.insert(key.clone());
        }
        if let Some(entry) = &cached.long_entry {
            if entry.preexisting_c2pa_generative {
                preexisting_c2pa_generative_detected = true;
            }
            if seen_long_ids.insert(entry.sample_id_blake3.clone()) {
                long_entries.push(entry.clone());
            }
        }
        let gain_sq = asset.track_volume_linear.max(0.0).powi(2);
        let energy = cached.rms_sq * cached.duration_seconds.max(0.0) * gain_sq;
        match asset.category {
            SampleCategory::Recorded => rec_energy += energy,
            SampleCategory::ProcessedFreeze => frz_energy += energy,
            SampleCategory::Imported => imp_energy += energy,
            SampleCategory::Other => oth_energy += energy,
        }
        clips.push(ArrangementAudioClip {
            mono_samples: &cached.mono_samples,
            sample_rate_hz: cached.sample_rate_hz,
            start_beat: asset.clip_start_beat,
            end_beat: asset.clip_end_beat,
            sample_offset_seconds: 0.0,
            track_gain_linear: asset.track_volume_linear,
            volume_automation: &asset.track_volume_automation,
            warp_markers: &asset.warp_markers,
            is_warped: asset.is_warped,
            loop_on: asset.loop_on,
            loop_start_beat: asset.loop_start_beat,
            loop_end_beat: asset.loop_end_beat,
            start_relative_beat: asset.start_relative_beat,
        });
    }

    long_entries.sort_by(|a, b| a.sample_id_blake3.cmp(&b.sample_id_blake3));
    let total_energy = rec_energy + frz_energy + imp_energy + oth_energy;
    let (recorded_energy_ratio, freeze_energy_ratio, imported_energy_ratio) = if total_energy > 0.0
    {
        (
            rec_energy / total_energy,
            frz_energy / total_energy,
            imp_energy / total_energy,
        )
    } else {
        (0.0, 0.0, 0.0)
    };
    let summary = BrowserSampleSummary {
        valid_bwf_recorded_count: u32::try_from(bwf_recorded_seen.len()).unwrap_or(u32::MAX),
        preexisting_c2pa_generative_detected,
        recorded_energy_ratio,
        freeze_energy_ratio,
        imported_energy_ratio,
        long_entries,
        matched_local_samples,
        total_local_samples: parsed.local_sample_assets.len(),
    };
    (clips, summary)
}

#[allow(clippy::too_many_lines)]
fn evaluate_browser_audit(
    input: &BrowserAuditInput<'_>,
) -> Result<BrowserAirplaneAuditReport, String> {
    let ts = resolve_unix_ts(input.audit_timestamp_utc);
    let expected_pk = resolve_expected_pubkey(None)?;
    let registry = parse_and_verify_registry(input.registry_bytes, &expected_pk)?;
    let parsed = parse_project_local(
        input.als_bytes,
        input.main_mtime_utc,
        input.backups,
        input.amxd_source,
    )
    .map_err(|e| e.to_string())?;
    let session = &parsed.session;

    let (plugin_classification, unclassified_uids) =
        classify_session_plugins_browser(session, &registry)?;

    let decoded = decode_audio_bytes(input.master_bytes, AudioContainerHint::Auto)
        .map_err(|e| e.to_string())?;
    let master_mono = decoded.mono_samples();
    let master_spectral_telemetry =
        compute_latent_spectral_telemetry(&decoded).map_err(|e| e.to_string())?;
    let perceptual_fingerprint = compute_perceptual_fingerprint(&decoded).ok();

    let (clips, mut sample_summary) = collect_browser_clip_assets(&parsed, input.sample_assets);

    let (
        r_global_correlation,
        band_correlations,
        log_rms_r_global,
        log_rms_band_correlations,
        stem_split_forensics,
        exported_stems_count,
        midi_onset_correlation,
    ) = if input.stem_assets.len() >= 2 {
        let mut sorted_stems: Vec<&CachedBrowserStem> = input.stem_assets.iter().collect();
        sorted_stems.sort_by(|a, b| a.relative_path_lower.cmp(&b.relative_path_lower));
        let mut seen_long: BTreeSet<Blake3Hex> = sample_summary
            .long_entries
            .iter()
            .map(|e| e.sample_id_blake3.clone())
            .collect();
        let mut stem_energy = 0.0_f64;
        let mut stem_clips = Vec::with_capacity(sorted_stems.len());
        for stem in &sorted_stems {
            if let Some(entry) = &stem.long_entry {
                if entry.preexisting_c2pa_generative {
                    sample_summary.preexisting_c2pa_generative_detected = true;
                }
                if seen_long.insert(entry.sample_id_blake3.clone()) {
                    sample_summary.long_entries.push(entry.clone());
                }
            }
            stem_energy += stem.rms_sq * stem.duration_seconds.max(0.0);
            let end_beat = seconds_to_beats(&session.tempo_automation, stem.duration_seconds)
                .map_err(|e| e.to_string())?;
            if end_beat > 0.0 {
                stem_clips.push(ArrangementAudioClip {
                    mono_samples: &stem.mono_samples,
                    sample_rate_hz: stem.sample_rate_hz,
                    start_beat: 0.0,
                    end_beat,
                    sample_offset_seconds: 0.0,
                    track_gain_linear: 1.0,
                    volume_automation: &[],
                    warp_markers: &[],
                    is_warped: false,
                    loop_on: false,
                    loop_start_beat: 0.0,
                    loop_end_beat: 0.0,
                    start_relative_beat: 0.0,
                });
            }
        }
        sample_summary
            .long_entries
            .sort_by(|a, b| a.sample_id_blake3.cmp(&b.sample_id_blake3));
        if stem_energy > 0.0 && sample_summary.freeze_energy_ratio < 0.01 {
            sample_summary.freeze_energy_ratio = 1.0;
            sample_summary.recorded_energy_ratio = 0.0;
            sample_summary.imported_energy_ratio = 0.0;
        }
        let dual = compute_master_arrangement_correlations_dual(
            &master_mono,
            decoded.format.sample_rate_hz,
            &session.tempo_automation,
            &stem_clips,
            &[],
            1.0,
            &[],
        )
        .map_err(|e| e.to_string())?;
        let stem_split = analyze_stem_split_forensics(
            &master_mono,
            decoded.format.sample_rate_hz,
            &session.tempo_automation,
            &stem_clips,
            dual.linear_bands.optimal_lag_seconds,
        )
        .map_err(|e| e.to_string())?;
        let stems_count = u32::try_from(sorted_stems.len()).unwrap_or(u32::MAX);
        (
            dual.linear_r_global,
            dual.linear_bands,
            Some(dual.log_rms_r_global),
            Some(dual.log_rms_bands),
            stem_split,
            stems_count,
            None,
        )
    } else {
        let dual = compute_master_arrangement_correlations_dual(
            &master_mono,
            decoded.format.sample_rate_hz,
            &session.tempo_automation,
            &clips,
            &session.local_midi_activity,
            parsed.master_volume_linear,
            &parsed.master_volume_automation,
        )
        .map_err(|e| e.to_string())?;
        let stem_split = if clips.is_empty() {
            None
        } else {
            analyze_stem_split_forensics(
                &master_mono,
                decoded.format.sample_rate_hz,
                &session.tempo_automation,
                &clips,
                dual.linear_bands.optimal_lag_seconds,
            )
            .map_err(|e| e.to_string())?
        };
        let (log_r, log_b) = if clips.is_empty() {
            (None, None)
        } else {
            (Some(dual.log_rms_r_global), Some(dual.log_rms_bands))
        };
        let midi_onset = if session.local_midi_activity.is_empty() {
            None
        } else {
            compute_midi_onset_master_correlation(
                &master_mono,
                decoded.format.sample_rate_hz,
                &session.tempo_automation,
                &session.local_midi_activity,
            )
            .map_err(|e| e.to_string())?
        };
        (
            dual.linear_r_global,
            dual.linear_bands,
            log_r,
            log_b,
            stem_split,
            0,
            midi_onset,
        )
    };

    let (tap_r_global, tap_band_correlations, tap_playhead_continuity_ratio, tap_witness_blake3) =
        if let Some(witness) = input.tap_witness {
            witness.validate().map_err(|e| e.to_string())?;
            let (r_tap, bands_tap) = verify_master_against_tap_witness(
                &master_mono,
                decoded.format.sample_rate_hz,
                witness,
            )
            .map_err(|e| e.to_string())?;
            (
                Some(r_tap),
                Some(bands_tap),
                Some(witness.daw_playhead_continuity_ratio),
                input.tap_witness_blake3.cloned(),
            )
        } else {
            (None, None, None, None)
        };

    let structural_indicators = build_browser_structural_indicators(
        session,
        &sample_summary,
        stem_split_forensics.clone(),
        exported_stems_count,
        midi_onset_correlation,
        input.tap_witness.is_some(),
        tap_playhead_continuity_ratio,
        tap_witness_blake3,
    );
    let active_plugins_evaluated = session.active_plugins.len();
    let external_sample_count = parsed.external_sample_refs.len();
    let unrolled_midi_events = session.local_midi_activity.len();
    let duration_seconds = decoded.format.duration_seconds;

    let digest = ForensicDigest {
        schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
        assertion_label: C2PA_AUDIT_ASSERTION_LABEL.to_owned(),
        audit_timestamp_utc: ts,
        pcm_audio_blake3: decoded.pcm_audio_blake3,
        pcm_format: decoded.format,
        als_project_tree_blake3: session.project_tree_blake3.clone(),
        extractor_version: env!("CARGO_PKG_VERSION").to_owned(),
        extractor_version_sha256: browser_extractor_sha256(),
        registry_version: registry.payload.registry_version,
        registry_salt_hex: registry.payload.salt_hex,
        host_daw: HostDawKind::AbletonLive,
        host_version_major: session.host_metadata.major_version,
        host_version_minor: session.host_metadata.minor_version,
        plugin_classification,
        unclassified_plugin_uids: unclassified_uids,
        r_global_correlation,
        band_correlations,
        structural_indicators,
        master_spectral_telemetry,
        long_sample_telemetries: sample_summary.long_entries,
        perceptual_fingerprint,
        log_rms_r_global,
        log_rms_band_correlations,
        tap_r_global,
        tap_band_correlations,
    };
    digest.validate().map_err(|e| e.to_string())?;
    let reproducible_core_blake3 = digest
        .reproducible_core_blake3()
        .map_err(|e| e.to_string())?;

    let (active_midi, _, _, _) = count_active_tracks(session);
    let predicted_profile = if exported_stems_count >= 2
        || (sample_summary.freeze_energy_ratio + sample_summary.recorded_energy_ratio) >= 0.65
    {
        "STEMS_OR_FROZEN_GOLD"
    } else if digest.structural_indicators.tap_witness_present {
        "master_tap_witness"
    } else if exported_stems_count == 0
        && active_midi >= 2
        && sample_summary.freeze_energy_ratio < 0.25
        && sample_summary.recorded_energy_ratio < 0.25
    {
        "STRUCTURAL_DAW_ZERO_FRICTION"
    } else {
        "STANDARD"
    };

    let predicted_craft_designation = if digest.plugin_classification.class_c_count > 0
        || digest.plugin_classification.historical_class_c_count > 0
    {
        "AUTONOMOUS_AI_REJECTED"
    } else if digest.plugin_classification.class_b_comp_count > 0
        || digest.plugin_classification.historical_class_b_comp_count > 0
    {
        "CO_ASSISTED_COMPOSITION"
    } else if digest.plugin_classification.class_b_count > 0 {
        "HUMAN_WITH_TECH_ASSIST"
    } else {
        "PURE_HUMAN_CRAFT"
    };

    let summary = BrowserAuditSummary {
        r_global_correlation: digest.r_global_correlation,
        log_rms_r_global: digest.log_rms_r_global,
        tap_r_global: digest.tap_r_global,
        midi_onset_correlation: digest.structural_indicators.midi_onset_correlation,
        exported_stems_count: digest.structural_indicators.exported_stems_count,
        predicted_profile,
        optimal_lag_seconds: digest.band_correlations.optimal_lag_seconds,
        active_plugins_evaluated,
        class_a_count: digest.plugin_classification.class_a_count,
        class_b_count: digest.plugin_classification.class_b_count,
        class_b_comp_count: digest.plugin_classification.class_b_comp_count,
        class_c_count: digest.plugin_classification.class_c_count,
        historical_class_b_count: digest.plugin_classification.historical_class_b_count,
        historical_class_b_comp_count: digest.plugin_classification.historical_class_b_comp_count,
        historical_class_c_count: digest.plugin_classification.historical_class_c_count,
        class_b_comp_track_ratio_bp: digest.plugin_classification.class_b_comp_track_ratio_bp,
        predicted_craft_designation,
        unclassified_plugin_count: digest.unclassified_plugin_uids.len(),
        external_sample_count,
        unrolled_midi_events,
        backup_snapshot_count: digest.structural_indicators.backup_snapshot_count,
        backup_min_pointee_continuity: digest.structural_indicators.backup_min_pointee_continuity,
        matched_local_samples: sample_summary.matched_local_samples,
        total_local_samples: sample_summary.total_local_samples,
        freeze_energy_ratio: sample_summary.freeze_energy_ratio,
        recorded_energy_ratio: sample_summary.recorded_energy_ratio,
        imported_energy_ratio: sample_summary.imported_energy_ratio,
        stem_split_suspicion_score: stem_split_forensics
            .as_ref()
            .map(|s| s.stem_split_suspicion_score),
        pcm_audio_blake3: digest.pcm_audio_blake3.as_str().to_owned(),
        reproducible_core_blake3: reproducible_core_blake3.as_str().to_owned(),
        duration_seconds,
        registry_version: digest.registry_version.clone(),
    };

    Ok(BrowserAirplaneAuditReport {
        ok: true,
        mode: "BROWSER_AIRPLANE_AUDIT",
        summary: Some(summary),
        digest: Some(digest),
        error: None,
    })
}

/// Streaming client-side session builder for full Ableton Live project folders (`Backup/` + `Samples/` + `.amxd`).
#[wasm_bindgen]
#[derive(Debug, Default)]
pub struct BrowserProjectSession {
    main_als_bytes: Option<Vec<u8>>,
    main_als_mtime_utc: i64,
    backups: Vec<BackupFileInput>,
    amxd_source: InMemoryProjectSource,
    amxd_count: usize,
    sample_assets: HashMap<String, CachedBrowserSample>,
    stem_assets: Vec<CachedBrowserStem>,
    tap_witness: Option<MasterTapWitness>,
    tap_witness_blake3: Option<Blake3Hex>,
    expected_categories: HashMap<String, SampleCategory>,
}

#[wasm_bindgen]
impl BrowserProjectSession {
    /// Creates an empty client-side project session in browser RAM.
    #[must_use]
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads or replaces the main `.als` project file and returns preflight + required sample paths.
    pub fn set_main_als(&mut self, als_bytes: &[u8], mtime_utc_sec: Option<f64>) -> String {
        let mtime = mtime_utc_sec
            .filter(|v| v.is_finite() && *v > 0.0)
            .map_or(0_i64, |v| {
                #[allow(clippy::cast_possible_truncation)]
                {
                    v.floor() as i64
                }
            });
        match parse_project_local(als_bytes, mtime, &self.backups, &self.amxd_source) {
            Ok(parsed) => {
                self.main_als_bytes = Some(als_bytes.to_vec());
                self.main_als_mtime_utc = mtime;
                self.expected_categories.clear();
                for asset in &parsed.local_sample_assets {
                    self.expected_categories.insert(
                        asset.sanitized_rel_path.to_ascii_lowercase(),
                        asset.category,
                    );
                }
                serialize_json(&build_preflight_report_from_parsed(
                    &parsed,
                    self.stem_assets.len(),
                    self.tap_witness.is_some(),
                ))
            }
            Err(err) => {
                let err_msg = err.to_string();
                serialize_json(&BrowserAlsPreflightReport {
                    ok: false,
                    host_daw: "Ableton Live",
                    host_version: None,
                    active_track_count: 0,
                    active_midi_tracks: 0,
                    active_audio_tracks: 0,
                    enabled_midi_notes: 0,
                    unrolled_midi_events: 0,
                    active_plugin_count: 0,
                    local_sample_count: 0,
                    external_sample_count: 0,
                    unfrozen_midi_tracks_estimate: 0,
                    detected_stems_count: self.stem_assets.len(),
                    tap_witness_detected: self.tap_witness.is_some(),
                    backup_count: 0,
                    backup_min_pointee_continuity: None,
                    required_sample_paths: Vec::new(),
                    readiness: "ERROR",
                    message_fr: format!("Impossible d'analyser le fichier .als : {err_msg}"),
                    message_en: format!("Unable to parse .als project: {err_msg}"),
                    tracks_to_freeze: Vec::new(),
                    internal_sequencer_tracks: Vec::new(),
                    musician_summary_fr: format!(
                        "Impossible de lire ce fichier projet : {err_msg}"
                    ),
                    musician_summary_en: format!("Unable to read this project file: {err_msg}"),
                    musician_steps_fr: Vec::new(),
                    musician_steps_en: Vec::new(),
                    error: Some(err_msg),
                })
            }
        }
    }

    /// Adds a backup `.als` snapshot from `Backup/` into RAM (`max 256`, `<= 32 MiB` each).
    pub fn add_backup_als(
        &mut self,
        relative_path: &str,
        bytes: &[u8],
        mtime_utc_sec: Option<f64>,
    ) -> String {
        let res = (|| -> Result<BrowserAssetIngestReport, String> {
            let clean = sanitize_relative_path(relative_path).map_err(|e| e.to_string())?;
            if bytes.len() > MAX_BROWSER_BACKUP_BYTES {
                return Err(format!(
                    "backup exceeds {MAX_BROWSER_BACKUP_BYTES} byte limit: {clean}"
                ));
            }
            if !clean.to_ascii_lowercase().starts_with("backup/")
                || !clean.to_ascii_lowercase().ends_with(".als")
            {
                return Err(format!("expected Backup/*.als relative path, got {clean}"));
            }
            let fallback_mtime_utc = mtime_utc_sec
                .filter(|v| v.is_finite() && *v > 0.0)
                .map(|v| {
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        v.floor() as i64
                    }
                });
            if let Some(existing) = self
                .backups
                .iter_mut()
                .find(|b| b.relative_path.eq_ignore_ascii_case(&clean))
            {
                existing.bytes = bytes.to_vec();
                existing.fallback_mtime_utc = fallback_mtime_utc;
            } else {
                if self.backups.len() >= MAX_BROWSER_BACKUPS {
                    return Err(format!("exceeded {MAX_BROWSER_BACKUPS} backup limit"));
                }
                self.backups.push(BackupFileInput {
                    relative_path: clean.clone(),
                    bytes: bytes.to_vec(),
                    fallback_mtime_utc,
                });
                self.backups
                    .sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
            }
            Ok(BrowserAssetIngestReport {
                ok: true,
                relative_path: clean,
                count: self.backups.len(),
                duration_seconds: None,
                error: None,
            })
        })();
        match res {
            Ok(ok_rep) => serialize_json(&ok_rep),
            Err(err) => serialize_json(&BrowserAssetIngestReport {
                ok: false,
                relative_path: relative_path.to_owned(),
                count: self.backups.len(),
                duration_seconds: None,
                error: Some(err),
            }),
        }
    }

    /// Registers a Max for Live `.amxd` patch bytes from the project folder.
    pub fn add_amxd_file(&mut self, relative_path: &str, bytes: &[u8]) -> String {
        let res = (|| -> Result<BrowserAssetIngestReport, String> {
            let clean = sanitize_relative_path(relative_path).map_err(|e| e.to_string())?;
            if bytes.len() > MAX_BROWSER_AMXD_BYTES {
                return Err(format!("amxd file exceeds limit: {clean}"));
            }
            self.amxd_source
                .insert(&clean, bytes.to_vec())
                .map_err(|e| e.to_string())?;
            self.amxd_count = self.amxd_count.saturating_add(1);
            Ok(BrowserAssetIngestReport {
                ok: true,
                relative_path: clean,
                count: self.amxd_count,
                duration_seconds: None,
                error: None,
            })
        })();
        match res {
            Ok(ok_rep) => serialize_json(&ok_rep),
            Err(err) => serialize_json(&BrowserAssetIngestReport {
                ok: false,
                relative_path: relative_path.to_owned(),
                count: self.amxd_count,
                duration_seconds: None,
                error: Some(err),
            }),
        }
    }

    /// Decodes a project-local audio sample into mono PCM telemetry and drops raw container bytes.
    pub fn add_sample_file(&mut self, relative_path: &str, raw_bytes: &[u8]) -> String {
        let res = (|| -> Result<BrowserAssetIngestReport, String> {
            let clean = sanitize_relative_path(relative_path).map_err(|e| e.to_string())?;
            if raw_bytes.len() > MAX_BROWSER_SAMPLE_BYTES {
                return Err(format!(
                    "sample exceeds {MAX_BROWSER_SAMPLE_BYTES} byte limit: {clean}"
                ));
            }
            let key = clean.to_ascii_lowercase();
            if !self.sample_assets.contains_key(&key)
                && self.sample_assets.len() >= MAX_BROWSER_SAMPLES
            {
                return Err(format!("exceeded {MAX_BROWSER_SAMPLES} sample limit"));
            }

            let category = self
                .expected_categories
                .get(&key)
                .copied()
                .unwrap_or_else(|| classify_sample_path(&clean));

            let mut id_hasher = blake3::Hasher::new();
            id_hasher.update(clean.as_bytes());
            id_hasher.update(raw_bytes);
            let sample_id = Blake3Hex::from_bytes(*id_hasher.finalize().as_bytes());

            let valid_bwf_recorded = if category == SampleCategory::Recorded {
                parse_bwf_bext(raw_bytes)
                    .map_err(|e| e.to_string())?
                    .is_some_and(|summary| summary.has_valid_temporal_coherence)
            } else {
                false
            };

            let decoded = decode_audio_bytes(raw_bytes, AudioContainerHint::Auto)
                .map_err(|e| e.to_string())?;
            let mono_samples = decoded.mono_samples();
            #[allow(clippy::cast_precision_loss)]
            let rms_sq = if mono_samples.is_empty() {
                0.0
            } else {
                mono_samples.iter().map(|s| s * s).sum::<f64>() / (mono_samples.len() as f64)
            };
            let long_entry = if decoded.format.duration_seconds > LONG_SAMPLE_THRESHOLD_SECONDS {
                inspect_long_sample(raw_bytes, AudioContainerHint::Auto, sample_id, category)
                    .map_err(|e| e.to_string())?
            } else {
                None
            };
            let duration_seconds = decoded.format.duration_seconds;

            self.sample_assets.insert(
                key,
                CachedBrowserSample {
                    mono_samples,
                    sample_rate_hz: decoded.format.sample_rate_hz,
                    duration_seconds,
                    rms_sq,
                    valid_bwf_recorded,
                    long_entry,
                },
            );
            Ok(BrowserAssetIngestReport {
                ok: true,
                relative_path: clean,
                count: self.sample_assets.len(),
                duration_seconds: Some(duration_seconds),
                error: None,
            })
        })();
        match res {
            Ok(ok_rep) => serialize_json(&ok_rep),
            Err(err) => serialize_json(&BrowserAssetIngestReport {
                ok: false,
                relative_path: relative_path.to_owned(),
                count: self.sample_assets.len(),
                duration_seconds: None,
                error: Some(err),
            }),
        }
    }

    /// Decodes an exported individual DAW stem (`stems/`, any selected folder, etc.) in RAM.
    pub fn add_stem_file(&mut self, relative_path: &str, raw_bytes: &[u8]) -> String {
        let res = (|| -> Result<BrowserAssetIngestReport, String> {
            let clean = sanitize_relative_path(relative_path).map_err(|e| e.to_string())?;
            if raw_bytes.len() > MAX_BROWSER_SAMPLE_BYTES {
                return Err(format!(
                    "stem exceeds {MAX_BROWSER_SAMPLE_BYTES} byte limit: {clean}"
                ));
            }
            let key = clean.to_ascii_lowercase();
            let existing_idx = self
                .stem_assets
                .iter()
                .position(|s| s.relative_path_lower == key);
            if existing_idx.is_none() && self.stem_assets.len() >= MAX_BROWSER_STEMS {
                return Err(format!("exceeded {MAX_BROWSER_STEMS} stem limit"));
            }

            let file_name_key = clean
                .rsplit('/')
                .next()
                .unwrap_or(&clean)
                .to_ascii_lowercase();
            let mut id_hasher = Sha256::new();
            id_hasher.update(file_name_key.as_bytes());
            id_hasher.update(raw_bytes);
            let sample_id = Blake3Hex::from_bytes(id_hasher.finalize().into());

            let decoded = decode_audio_bytes(raw_bytes, AudioContainerHint::Auto)
                .map_err(|e| e.to_string())?;
            let mono_samples = decoded.mono_samples();
            #[allow(clippy::cast_precision_loss)]
            let rms_sq = if mono_samples.is_empty() {
                0.0
            } else {
                mono_samples.iter().map(|s| s * s).sum::<f64>() / (mono_samples.len() as f64)
            };
            let long_entry = if decoded.format.duration_seconds > LONG_SAMPLE_THRESHOLD_SECONDS {
                inspect_long_sample(
                    raw_bytes,
                    AudioContainerHint::Auto,
                    sample_id,
                    SampleCategory::ProcessedFreeze,
                )
                .map_err(|e| e.to_string())?
            } else {
                None
            };
            let duration_seconds = decoded.format.duration_seconds;
            let item = CachedBrowserStem {
                relative_path_lower: key,
                mono_samples,
                sample_rate_hz: decoded.format.sample_rate_hz,
                duration_seconds,
                rms_sq,
                long_entry,
            };
            if let Some(idx) = existing_idx {
                self.stem_assets[idx] = item;
            } else {
                self.stem_assets.push(item);
                self.stem_assets
                    .sort_by(|a, b| a.relative_path_lower.cmp(&b.relative_path_lower));
            }
            Ok(BrowserAssetIngestReport {
                ok: true,
                relative_path: clean,
                count: self.stem_assets.len(),
                duration_seconds: Some(duration_seconds),
                error: None,
            })
        })();
        match res {
            Ok(ok_rep) => serialize_json(&ok_rep),
            Err(err) => serialize_json(&BrowserAssetIngestReport {
                ok: false,
                relative_path: relative_path.to_owned(),
                count: self.stem_assets.len(),
                duration_seconds: None,
                error: Some(err),
            }),
        }
    }

    /// Validates and attaches a passive `VeriDAW Tap` sidecar witness (`.vdawtap`) JSON in RAM.
    pub fn set_tap_witness_json(&mut self, raw_json: &str) -> String {
        let res = (|| -> Result<BrowserAssetIngestReport, String> {
            if raw_json.len() > 64 * 1024 {
                return Err(".vdawtap exceeds 64 KiB cap".to_owned());
            }
            let witness: MasterTapWitness = serde_json::from_str(raw_json)
                .map_err(|e| format!("invalid .vdawtap JSON: {e}"))?;
            witness.validate().map_err(|e| e.to_string())?;
            let hash = witness
                .canonical_witness_blake3()
                .map_err(|e| e.to_string())?;
            self.tap_witness = Some(witness);
            self.tap_witness_blake3 = Some(hash);
            Ok(BrowserAssetIngestReport {
                ok: true,
                relative_path: "session.vdawtap".to_owned(),
                count: 1,
                duration_seconds: None,
                error: None,
            })
        })();
        match res {
            Ok(ok_rep) => serialize_json(&ok_rep),
            Err(err) => serialize_json(&BrowserAssetIngestReport {
                ok: false,
                relative_path: "session.vdawtap".to_owned(),
                count: usize::from(self.tap_witness.is_some()),
                duration_seconds: None,
                error: Some(err),
            }),
        }
    }

    /// Runs the full offline audit across main `.als`, `Backup/`, `.amxd`, local samples, stems, and master audio.
    #[must_use]
    pub fn finalize_audit_json(
        &self,
        master_bytes: &[u8],
        registry_bytes: &[u8],
        audit_timestamp_utc: Option<f64>,
    ) -> String {
        let Some(als_bytes) = self.main_als_bytes.as_deref() else {
            return serialize_json(&BrowserAirplaneAuditReport {
                ok: false,
                mode: "BROWSER_AIRPLANE_AUDIT",
                summary: None,
                digest: None,
                error: Some("main .als has not been loaded via set_main_als".to_owned()),
            });
        };
        let main_mtime = if self.main_als_mtime_utc > 0 {
            self.main_als_mtime_utc
        } else {
            resolve_unix_ts(audit_timestamp_utc)
        };
        match evaluate_browser_audit(&BrowserAuditInput {
            als_bytes,
            main_mtime_utc: main_mtime,
            backups: &self.backups,
            amxd_source: &self.amxd_source,
            sample_assets: &self.sample_assets,
            stem_assets: &self.stem_assets,
            tap_witness: self.tap_witness.as_ref(),
            tap_witness_blake3: self.tap_witness_blake3.as_ref(),
            master_bytes,
            registry_bytes,
            audit_timestamp_utc,
        }) {
            Ok(report) => serialize_json(&report),
            Err(err) => serialize_json(&BrowserAirplaneAuditReport {
                ok: false,
                mode: "BROWSER_AIRPLANE_AUDIT",
                summary: None,
                digest: None,
                error: Some(err),
            }),
        }
    }
}

/// Computes a zero-knowledge `ForensicDigest` 100% in browser RAM (`Airplane Mode`) against the
/// Ed25519-verified Strate B salted registry (`plugins_registry.bin`).
#[must_use]
#[wasm_bindgen]
pub fn audit_ableton_browser_json(
    als_bytes: &[u8],
    master_bytes: &[u8],
    registry_bytes: &[u8],
    audit_timestamp_utc: Option<f64>,
) -> String {
    let empty_source = InMemoryProjectSource::new();
    let empty_samples = HashMap::new();
    let main_mtime = resolve_unix_ts(audit_timestamp_utc);
    match evaluate_browser_audit(&BrowserAuditInput {
        als_bytes,
        main_mtime_utc: main_mtime,
        backups: &[],
        amxd_source: &empty_source,
        sample_assets: &empty_samples,
        stem_assets: &[],
        tap_witness: None,
        tap_witness_blake3: None,
        master_bytes,
        registry_bytes,
        audit_timestamp_utc,
    }) {
        Ok(report) => serialize_json(&report),
        Err(err) => serialize_json(&BrowserAirplaneAuditReport {
            ok: false,
            mode: "BROWSER_AIRPLANE_AUDIT",
            summary: None,
            digest: None,
            error: Some(err),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use c2pa::assertions::DigitalSourceType;
    use c2pa::{Builder, BuilderIntent, SigningAlg, create_signer};
    use ed25519_dalek::{Signer as _, SigningKey};
    use forensic_types::{
        Blake3Hex, CertificatePayload, CertificateTier, RevocationIndexEntry, ScoringProfile,
        Sha256Hex, StaticRevocationIndexPayload,
    };
    use hound::{SampleFormat, WavSpec, WavWriter};
    use serde_json::Value;
    use std::collections::BTreeMap;
    use std::f64::consts::PI;
    use std::path::PathBuf;

    // TEST-ONLY UNTRUSTED SYNTHETIC FIXTURE (`O=VeriDAW Synthetic Test`, Ed25519).
    const SYNTHETIC_C2PA_CERT_CHAIN_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBsjCCAWSgAwIBAgIBAjAFBgMrZXAwRzEfMB0GA1UECgwWVmVyaURBVyBTeW50\n\
aGV0aWMgVGVzdDEkMCIGA1UEAwwbVmVyaURBVyBVbnRydXN0ZWQgVGVzdCBSb290\n\
MB4XDTI2MDEwMTAwMDAwMFoXDTM1MTIzMDAwMDAwMFowRzEfMB0GA1UECgwWVmVy\n\
aURBVyBTeW50aGV0aWMgVGVzdDEkMCIGA1UEAwwbVmVyaURBVyBVbnRydXN0ZWQg\n\
VGVzdCBMZWFmMCowBQYDK2VwAyEAWHqfndveaiMp4PWTwiOd8hMI1ELvZ8c4bDtf\n\
Sjk7PzmjdTBzMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQM\n\
MAoGCCsGAQUFBwMEMB0GA1UdDgQWBBQgwXbQZ843fPxZ120+mgSc+WpInjAfBgNV\n\
HSMEGDAWgBSlpcdlstdyQO3zmzZS2m+axUmUUzAFBgMrZXADQQAw5e0pl0CqSjfr\n\
DXhbp9DDhYWspqxCa522aSq0CXAUL6aLz2Z3iVaBsrey058VKCMFovaKo2mgsE41\n\
rmxAZNwF\n\
-----END CERTIFICATE-----\n\
-----BEGIN CERTIFICATE-----\n\
MIIBgjCCATSgAwIBAgIBATAFBgMrZXAwRzEfMB0GA1UECgwWVmVyaURBVyBTeW50\n\
aGV0aWMgVGVzdDEkMCIGA1UEAwwbVmVyaURBVyBVbnRydXN0ZWQgVGVzdCBSb290\n\
MB4XDTI2MDEwMTAwMDAwMFoXDTM1MTIzMDAwMDAwMFowRzEfMB0GA1UECgwWVmVy\n\
aURBVyBTeW50aGV0aWMgVGVzdDEkMCIGA1UEAwwbVmVyaURBVyBVbnRydXN0ZWQg\n\
VGVzdCBSb290MCowBQYDK2VwAyEAMHsVEEc8adAB5OgZgKdK8gRPM5bqfQeXDXeL\n\
1BcT+z+jRTBDMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEGMB0G\n\
A1UdDgQWBBSlpcdlstdyQO3zmzZS2m+axUmUUzAFBgMrZXADQQDgcXWfY5pJ0sBb\n\
gkXkGgJXEq+Clr4NwFUTxR1F1AO4ajeff5Ancp/KUstuG01Moyf0COIGc3yq12Mg\n\
uFO6SScL\n\
-----END CERTIFICATE-----\n";

    const SYNTHETIC_C2PA_PRIVATE_KEY_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----\n\
MC4CAQAwBQYDK2VwBCIEIKQA/75esBAwd3IP676M3PKTWhkHzOA7+exQNtjgBVxY\n\
-----END PRIVATE KEY-----\n";

    fn data_dir() -> PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates")
            .parent()
            .expect("veridaw-public")
            .join("data")
    }

    fn encode_test_wav(rate: u32, flip_sample_zero: bool) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        let spec = WavSpec {
            channels: 1,
            sample_rate: rate,
            bits_per_sample: 16,
            sample_format: SampleFormat::Int,
        };
        {
            let mut w = WavWriter::new(&mut cursor, spec).expect("wav writer");
            for i in 0..4096 {
                let t = f64::from(i) / f64::from(rate);
                #[allow(clippy::cast_possible_truncation)]
                let mut s = ((2.0 * PI * 440.0 * t).sin() * 12_000.0).round() as i16;
                if flip_sample_zero && i == 100 {
                    s ^= 1;
                }
                w.write_sample(s).expect("write sample");
            }
            w.finalize().expect("finalize wav");
        }
        cursor.into_inner()
    }

    #[test]
    fn wasm_verifies_live_strate_b_files_and_rejects_tampering() {
        let info: Value = serde_json::from_str(&veridaw_wasm_info_json()).expect("info json");
        assert_eq!(
            info["pinned_authority_public_key"],
            PINNED_AUTHORITY_PUBLIC_KEY_HEX
        );

        let idx_str =
            std::fs::read_to_string(data_dir().join("status_index.signed.json")).expect("read idx");
        let idx_res: Value =
            serde_json::from_str(&verify_status_index_json(&idx_str, None)).expect("parse");
        assert_eq!(idx_res["ok"], Value::Bool(true));
        let seq = idx_res["index_sequence"]
            .as_u64()
            .expect("index_sequence must be integer");
        assert!(seq >= 1, "expected positive index_sequence, got {seq}");

        let tampered_idx = idx_str.replace(
            &format!(r#""index_sequence": {seq}"#),
            r#""index_sequence": 999"#,
        );
        assert_ne!(tampered_idx, idx_str, "tampering must mutate index JSON");
        let bad_idx: Value =
            serde_json::from_str(&verify_status_index_json(&tampered_idx, None)).expect("parse");
        assert_eq!(bad_idx["ok"], Value::Bool(false));

        let reg_bin = std::fs::read(data_dir().join("plugins_registry.bin")).expect("read reg bin");
        let reg_json =
            std::fs::read(data_dir().join("plugins_registry.json")).expect("read reg json");
        let bin_res: Value =
            serde_json::from_str(&verify_registry_bytes(&reg_bin, None)).expect("parse bin");
        let json_res: Value =
            serde_json::from_str(&verify_registry_bytes(&reg_json, None)).expect("parse json");
        assert_eq!(bin_res["ok"], Value::Bool(true));
        assert_eq!(json_res["ok"], Value::Bool(true));
        let entry_count = bin_res["entry_count"]
            .as_u64()
            .expect("entry_count must be integer");
        assert!(
            entry_count >= 274,
            "expected real + 256 chaff entries, got {entry_count}"
        );
    }

    fn build_signed_test_cert_and_wav(
        raw_wav: &[u8],
        pcm_blake3: Blake3Hex,
        signing_key: &SigningKey,
    ) -> (SignedCertificateRecord, Vec<u8>) {
        let pk_hex = Ed25519PublicKeyHex::from_bytes(signing_key.verifying_key().to_bytes());
        let cert_payload = CertificatePayload {
            schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
            certificate_id: "VDAW-WASMTEST0000001".to_owned(),
            pcm_audio_blake3: pcm_blake3,
            als_project_tree_blake3: Blake3Hex::from_bytes([0x12; 32]),
            digest_canonical_blake3: Blake3Hex::from_bytes([0x34; 32]),
            issued_at_utc: 1_764_000_000,
            status: CertificateStatus::Valid,
            tier: CertificateTier::Silver,
            scoring_profile: ScoringProfile::Standard,
            score_total: 91,
            registry_version: "2026.11.24-v1".to_owned(),
            extractor_version_sha256: Sha256Hex::from_bytes([0x56; 32]),
            engine_logic_sha256: Sha256Hex::from_bytes([0x78; 32]),
            has_class_b_assist_mention: false,
            unclassified_plugin_count: 0,
            authority_key_id: "veridaw-wasm-test-key".to_owned(),
            perceptual_fingerprint: None,
            craft_designation: None,
            pq_authority_key_id: None,
        };
        let sig = signing_key.sign(&cert_payload.signing_message_bytes().expect("cert msg"));
        let cert = SignedCertificateRecord {
            payload: cert_payload,
            authority_public_key: pk_hex,
            ed25519_signature: Ed25519SignatureHex::from_bytes(sig.to_bytes()),
            pq_algorithm: None,
            pq_authority_public_key: None,
            pq_signature: None,
        };
        let assertion = VeridawC2paAssertion {
            schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
            assertion_label: C2PA_AUDIT_ASSERTION_LABEL.to_owned(),
            certificate: cert.clone(),
        };
        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCreation));
        builder
            .add_assertion(C2PA_AUDIT_ASSERTION_LABEL, &assertion)
            .expect("add assertion");
        let signer = create_signer::from_keys(
            SYNTHETIC_C2PA_CERT_CHAIN_PEM,
            SYNTHETIC_C2PA_PRIVATE_KEY_PEM,
            SigningAlg::Ed25519,
            None,
        )
        .expect("signer");
        let mut src = Cursor::new(raw_wav);
        let mut out = Cursor::new(Vec::new());
        builder
            .sign(signer.as_ref(), "audio/wav", &mut src, &mut out)
            .expect("sign c2pa wav");
        (cert, out.into_inner())
    }

    #[test]
    fn wasm_audio_and_certificate_verify_c2pa_revocation_and_bit_flip() {
        let raw_wav = encode_test_wav(44_100, false);
        let (_, pcm_blake3) =
            compute_pcm_audio_blake3_only(&raw_wav, AudioContainerHint::Wav).expect("pcm hash");
        let signing_key = SigningKey::from_bytes(&[0x3B; 32]);
        let pk_hex = Ed25519PublicKeyHex::from_bytes(signing_key.verifying_key().to_bytes());
        let (cert, sealed_wav) =
            build_signed_test_cert_and_wav(&raw_wav, pcm_blake3.clone(), &signing_key);

        let ok_audio: Value = serde_json::from_str(&verify_audio_bytes(
            &sealed_wav,
            None,
            Some(pk_hex.as_str().to_owned()),
        ))
        .expect("parse");
        assert_eq!(ok_audio["ok"], Value::Bool(true));
        assert_eq!(ok_audio["has_veridaw_assertion"], Value::Bool(true));
        assert_eq!(ok_audio["c2pa_envelope_valid"], Value::Bool(true));
        assert_eq!(ok_audio["effective_status"], Value::from("VALID"));

        let mut map = BTreeMap::new();
        map.insert(
            pcm_blake3,
            RevocationIndexEntry {
                certificate_id: cert.payload.certificate_id.clone(),
                status: CertificateStatus::Revoked,
                tier: CertificateTier::Rejected,
                score_total: 0,
                updated_at_utc: 1_764_500_000,
                engine_logic_sha256: cert.payload.engine_logic_sha256.clone(),
                registry_version: "2026.12.01-v2".to_owned(),
                status_reason_code: "VETO_CLASS_C_PLUGIN".to_owned(),
                craft_designation: None,
            },
        );
        let idx_payload = StaticRevocationIndexPayload {
            schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
            index_sequence: 2,
            published_at_utc: 1_764_500_000,
            authority_key_id: cert.payload.authority_key_id.clone(),
            entries_by_pcm_blake3: map,
            pq_authority_key_id: None,
        };
        let idx_sig = signing_key.sign(&idx_payload.signing_message_bytes().expect("idx msg"));
        let rev_idx_json = serde_json::to_string(&StaticRevocationIndex {
            payload: idx_payload,
            authority_public_key: pk_hex.clone(),
            ed25519_signature: Ed25519SignatureHex::from_bytes(idx_sig.to_bytes()),
            pq_algorithm: None,
            pq_authority_public_key: None,
            pq_signature: None,
        })
        .expect("serialize index");

        let plain_rev: Value = serde_json::from_str(&verify_audio_bytes(
            &raw_wav,
            Some(rev_idx_json.clone()),
            Some(pk_hex.as_str().to_owned()),
        ))
        .expect("parse");
        assert_eq!(plain_rev["ok"], Value::Bool(true));
        assert_eq!(
            plain_rev["verification_mode"],
            Value::from("pcm_revocation_index_only")
        );
        assert_eq!(plain_rev["effective_status"], Value::from("REVOKED"));

        let cert_json = serde_json::to_string(&cert).expect("cert json");
        let cert_rev: Value = serde_json::from_str(&verify_certificate_json(
            &cert_json,
            Some(rev_idx_json),
            Some(pk_hex.as_str().to_owned()),
        ))
        .expect("parse cert rev");
        assert_eq!(cert_rev["effective_status"], Value::from("REVOKED"));

        let flipped_wav = encode_test_wav(44_100, true);
        let unindexed: Value = serde_json::from_str(&verify_audio_bytes(
            &flipped_wav,
            None,
            Some(pk_hex.as_str().to_owned()),
        ))
        .expect("parse flipped");
        assert_eq!(
            unindexed["verification_mode"],
            Value::from("pcm_hash_unindexed")
        );
        assert_ne!(unindexed["pcm_audio_blake3"], ok_audio["pcm_audio_blake3"]);
    }

    #[test]
    fn wasm_matches_attenuated_audio_via_perceptual_fingerprint() {
        let rate = 44_100_u32;
        let frames = rate * 4;
        let mut raw_samples = Vec::with_capacity(frames as usize);
        let mut att_samples = Vec::with_capacity(frames as usize);
        for i in 0..frames {
            let t = f64::from(i) / f64::from(rate);
            let env = if (i / 11_025) % 2 == 0 { 1.0 } else { 0.2 };
            let sig =
                env * (0.5 * (2.0 * PI * 440.0 * t).sin() + 0.35 * (2.0 * PI * 1320.0 * t).sin());
            #[allow(clippy::cast_possible_truncation)]
            raw_samples.push((sig * 20_000.0).round() as i16);
            #[allow(clippy::cast_possible_truncation)]
            att_samples.push((sig * 0.25 * 20_000.0).round() as i16);
        }
        let encode_i16_wav = |samples: &[i16]| -> Vec<u8> {
            let mut cursor = Cursor::new(Vec::new());
            let spec = WavSpec {
                channels: 1,
                sample_rate: rate,
                bits_per_sample: 16,
                sample_format: SampleFormat::Int,
            };
            {
                let mut w = WavWriter::new(&mut cursor, spec).expect("wav writer");
                for &s in samples {
                    w.write_sample(s).expect("write");
                }
                w.finalize().expect("finalize");
            }
            cursor.into_inner()
        };
        let raw_wav = encode_i16_wav(&raw_samples);
        let att_wav = encode_i16_wav(&att_samples);

        let decoded_raw =
            decode_audio_bytes(&raw_wav, AudioContainerHint::Wav).expect("decode raw");
        let fp = compute_perceptual_fingerprint(&decoded_raw).expect("compute fp");
        let signing_key = SigningKey::from_bytes(&[0x6C; 32]);
        let pk_hex = Ed25519PublicKeyHex::from_bytes(signing_key.verifying_key().to_bytes());
        let cert_payload = CertificatePayload {
            schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
            certificate_id: "VDAW-WASMFPTEST0001".to_owned(),
            pcm_audio_blake3: decoded_raw.pcm_audio_blake3,
            als_project_tree_blake3: Blake3Hex::from_bytes([0x12; 32]),
            digest_canonical_blake3: Blake3Hex::from_bytes([0x34; 32]),
            issued_at_utc: 1_764_000_000,
            status: CertificateStatus::Valid,
            tier: CertificateTier::Silver,
            scoring_profile: ScoringProfile::Standard,
            score_total: 93,
            registry_version: "2026.11.24-v1".to_owned(),
            extractor_version_sha256: Sha256Hex::from_bytes([0x56; 32]),
            engine_logic_sha256: Sha256Hex::from_bytes([0x78; 32]),
            has_class_b_assist_mention: false,
            unclassified_plugin_count: 0,
            authority_key_id: "veridaw-wasm-fp-test".to_owned(),
            perceptual_fingerprint: Some(fp),
            craft_designation: None,
            pq_authority_key_id: None,
        };
        let sig = signing_key.sign(&cert_payload.signing_message_bytes().expect("msg"));
        let cert_json = serde_json::to_string(&SignedCertificateRecord {
            payload: cert_payload,
            authority_public_key: pk_hex.clone(),
            ed25519_signature: Ed25519SignatureHex::from_bytes(sig.to_bytes()),
            pq_algorithm: None,
            pq_authority_public_key: None,
            pq_signature: None,
        })
        .expect("cert json");

        let match_res: Value = serde_json::from_str(&verify_audio_against_certificate_json(
            &att_wav,
            &cert_json,
            None,
            Some(pk_hex.as_str().to_owned()),
        ))
        .expect("parse match");
        assert_eq!(match_res["ok"], Value::Bool(true));
        assert_eq!(match_res["pcm_exact_match"], Value::Bool(false));
        assert_eq!(match_res["perceptual_match"], Value::Bool(true));
        assert_eq!(
            match_res["verification_mode"],
            Value::from("perceptual_fingerprint_match")
        );
    }

    #[test]
    fn wasm_studio_airplane_mode_preflight_and_audit_work_offline() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12050" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="200"/>
    <Tracks>
      <MidiTrack Id="1">
        <DeviceChain>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="1.0"/></Volume>
          </Mixer>
          <MainSequencer>
            <ClipTimeable>
              <ArrangerAutomation>
                <Events>
                  <MidiClip Id="10">
                    <CurrentStart Value="0"/>
                    <CurrentEnd Value="16"/>
                    <Loop><LoopOn Value="false"/><LoopStart Value="0"/><LoopEnd Value="4"/><StartRelative Value="0"/></Loop>
                    <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
                      <MidiNoteEvent Time="0" Duration="0.5" Velocity="96" OffVelocity="64" VelocityDeviation="2"/>
                      <MidiNoteEvent Time="4" Duration="0.5" Velocity="84" OffVelocity="60" VelocityDeviation="-2"/>
                      <MidiNoteEvent Time="8" Duration="0.5" Velocity="92" OffVelocity="64" VelocityDeviation="1"/>
                      <MidiNoteEvent Time="12" Duration="0.5" Velocity="88" OffVelocity="62" VelocityDeviation="0"/>
                    </Notes></KeyTrack></KeyTracks></Notes>
                  </MidiClip>
                </Events>
              </ArrangerAutomation>
            </ClipTimeable>
          </MainSequencer>
          <AudioOutRoutings>
            <AudioOut><Target Value="AudioOut/Master"/><PointeeId Value="11"/><PointeeId Value="50"/><PointeeId Value="{next_id}"/></AudioOut>
          </AudioOutRoutings>
          <DeviceChain><Devices>
            <Drift Id="50"><On><Manual Value="true"/></On></Drift>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MainTrack Id="99">
        <DeviceChain>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="1.0"/></Volume>
            <Tempo><Manual Value="120"/></Tempo>
          </Mixer>
        </DeviceChain>
      </MainTrack>
    </Tracks>
  </LiveSet>
</Ableton>"#;

        let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz_enc, xml.as_bytes()).expect("gz write");
        let als_gz = gz_enc.finish().expect("gz finish");

        let pf: Value =
            serde_json::from_str(&preflight_ableton_als_bytes(&als_gz)).expect("preflight");
        assert_eq!(pf["ok"], Value::Bool(true), "preflight failed: {pf}");
        assert_eq!(pf["active_midi_tracks"], Value::from(1));
        assert_eq!(pf["active_plugin_count"], Value::from(1));

        let rate = 44_100_u32;
        let frames = rate * 8;
        let mut cursor = Cursor::new(Vec::new());
        {
            let spec = WavSpec {
                channels: 1,
                sample_rate: rate,
                bits_per_sample: 16,
                sample_format: SampleFormat::Int,
            };
            let mut w = WavWriter::new(&mut cursor, spec).expect("wav");
            for i in 0..frames {
                let t = f64::from(i) / f64::from(rate);
                let beat = t * 2.0;
                let phase = beat % 4.0;
                let env = if phase < 0.3 { 0.9 } else { 0.05 };
                let s = (env * (2.0 * PI * 440.0 * t).sin() * 20_000.0).round();
                #[allow(clippy::cast_possible_truncation)]
                w.write_sample(s as i16).expect("sample");
            }
            w.finalize().expect("fin");
        }
        let wav_bytes = cursor.into_inner();
        let reg_bin = std::fs::read(data_dir().join("plugins_registry.bin")).expect("read reg");

        let audit_res: Value = serde_json::from_str(&audit_ableton_browser_json(
            &als_gz,
            &wav_bytes,
            &reg_bin,
            Some(1_764_600_000.0),
        ))
        .expect("parse audit");
        assert_eq!(
            audit_res["ok"],
            Value::Bool(true),
            "audit failed: {audit_res}"
        );
        assert_eq!(
            audit_res["summary"]["unclassified_plugin_count"],
            Value::from(0)
        );
        assert_eq!(audit_res["summary"]["class_a_count"], Value::from(1));
        assert!(audit_res["digest"]["pcm_audio_blake3"].is_string());
    }

    fn build_two_stem_als_fixture(next_id: u32) -> Vec<u8> {
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12050" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="{next_id}"/>
    <Tracks>
      <MidiTrack Id="1">
        <Freeze Value="true"/>
        <DeviceChain>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="1.0"/></Volume>
          </Mixer>
          <FreezeSequencer>
            <ClipTimeable>
              <ArrangerAutomation>
                <Events>
                  <AudioClip Id="11">
                    <CurrentStart Value="0"/>
                    <CurrentEnd Value="8"/>
                    <IsWarped Value="false"/>
                    <Loop><LoopOn Value="false"/><LoopStart Value="0"/><LoopEnd Value="4"/><StartRelative Value="0"/></Loop>
                    <SampleRef><FileRef><RelativePath Value="Samples/Processed/Freeze/Freeze Synth.wav"/></FileRef></SampleRef>
                  </AudioClip>
                </Events>
              </ArrangerAutomation>
            </ClipTimeable>
          </FreezeSequencer>
          <AudioOutRoutings>
            <AudioOut><Target Value="AudioOut/Master"/><PointeeId Value="11"/><PointeeId Value="50"/><PointeeId Value="{next_id}"/></AudioOut>
          </AudioOutRoutings>
          <DeviceChain><Devices>
            <Drift Id="50"><On><Manual Value="true"/></On></Drift>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MidiTrack Id="2">
        <Freeze Value="true"/>
        <DeviceChain>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="1.0"/></Volume>
          </Mixer>
          <FreezeSequencer>
            <ClipTimeable>
              <ArrangerAutomation>
                <Events>
                  <AudioClip Id="12">
                    <CurrentStart Value="0"/>
                    <CurrentEnd Value="8"/>
                    <IsWarped Value="false"/>
                    <Loop><LoopOn Value="false"/><LoopStart Value="0"/><LoopEnd Value="4"/><StartRelative Value="0"/></Loop>
                    <SampleRef><FileRef><RelativePath Value="Samples/Processed/Freeze/Freeze Bass.wav"/></FileRef></SampleRef>
                  </AudioClip>
                </Events>
              </ArrangerAutomation>
            </ClipTimeable>
          </FreezeSequencer>
          <AudioOutRoutings>
            <AudioOut><Target Value="AudioOut/Master"/><PointeeId Value="12"/><PointeeId Value="51"/></AudioOut>
          </AudioOutRoutings>
          <DeviceChain><Devices>
            <Operator Id="51"><On><Manual Value="true"/></On></Operator>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MainTrack Id="99">
        <DeviceChain>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="1.0"/></Volume>
            <Tempo><Manual Value="120"/></Tempo>
          </Mixer>
        </DeviceChain>
      </MainTrack>
    </Tracks>
  </LiveSet>
</Ableton>"#
        );
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, xml.as_bytes()).expect("gz");
        gz.finish().expect("fin")
    }

    fn build_test_mono_wav(rate: u32, seconds: u32, amp_fn: &dyn Fn(f64) -> f64) -> Vec<u8> {
        let mut wav_cursor = Cursor::new(Vec::new());
        let spec = WavSpec {
            channels: 1,
            sample_rate: rate,
            bits_per_sample: 16,
            sample_format: SampleFormat::Int,
        };
        let mut w = WavWriter::new(&mut wav_cursor, spec).expect("wav");
        for i in 0..(rate * seconds) {
            let t = f64::from(i) / f64::from(rate);
            let s = amp_fn(t).clamp(-32_000.0, 32_000.0).round();
            #[allow(clippy::cast_possible_truncation)]
            w.write_sample(s as i16).expect("sample");
        }
        w.finalize().expect("fin");
        wav_cursor.into_inner()
    }

    #[test]
    fn browser_project_session_full_folder_parity_with_backups_freeze_and_stem_split() {
        let stem1_sample = |t: f64| -> f64 {
            let env = if (t * 2.0) % 2.0 < 0.4 { 0.7 } else { 0.04 };
            env * (2.0 * PI * 330.0 * t).sin() * 14_000.0
        };
        let stem2_sample = |t: f64| -> f64 {
            let env = if (t * 2.0 + 1.0) % 2.0 < 0.5 {
                0.65
            } else {
                0.03
            };
            env * (2.0 * PI * 110.0 * t).sin() * 12_000.0
        };
        let wav_stem1 = build_test_mono_wav(44_100, 4, &stem1_sample);
        let wav_stem2 = build_test_mono_wav(44_100, 4, &stem2_sample);
        let wav_master =
            build_test_mono_wav(44_100, 4, &|t| 0.9 * (stem1_sample(t) + stem2_sample(t)));

        let mut sess = BrowserProjectSession::new();
        for (idx, next_id) in [120_u32, 145, 175].iter().enumerate() {
            let idx_f64 = f64::from(u32::try_from(idx).expect("idx"));
            let b_res: Value = serde_json::from_str(&sess.add_backup_als(
                &format!("Backup/Project [2026-12-06 100{idx}].als"),
                &build_two_stem_als_fixture(*next_id),
                Some(1_764_500_000.0 + idx_f64 * 600.0),
            ))
            .expect("backup json");
            assert_eq!(b_res["ok"], Value::Bool(true), "backup failed: {b_res}");
        }

        let pf: Value = serde_json::from_str(
            &sess.set_main_als(&build_two_stem_als_fixture(200), Some(1_764_505_000.0)),
        )
        .expect("preflight");
        assert_eq!(pf["ok"], Value::Bool(true), "preflight failed: {pf}");
        assert_eq!(pf["backup_count"], Value::from(3));
        assert_eq!(
            pf["required_sample_paths"],
            Value::Array(vec![
                Value::String("Samples/Processed/Freeze/Freeze Bass.wav".to_owned()),
                Value::String("Samples/Processed/Freeze/Freeze Synth.wav".to_owned()),
            ])
        );

        let s1: Value = serde_json::from_str(
            &sess.add_sample_file("Samples/Processed/Freeze/Freeze Synth.wav", &wav_stem1),
        )
        .expect("sample1 json");
        assert_eq!(s1["ok"], Value::Bool(true), "sample1 failed: {s1}");
        let s2: Value = serde_json::from_str(
            &sess.add_sample_file("Samples/Processed/Freeze/Freeze Bass.wav", &wav_stem2),
        )
        .expect("sample2 json");
        assert_eq!(s2["ok"], Value::Bool(true), "sample2 failed: {s2}");

        let reg_bin = std::fs::read(data_dir().join("plugins_registry.bin")).expect("read reg");
        let audit_res: Value = serde_json::from_str(&sess.finalize_audit_json(
            &wav_master,
            &reg_bin,
            Some(1_764_600_000.0),
        ))
        .expect("audit json");
        assert_eq!(
            audit_res["ok"],
            Value::Bool(true),
            "audit failed: {audit_res}"
        );
        assert_eq!(
            audit_res["summary"]["backup_snapshot_count"],
            Value::from(3)
        );
        assert_eq!(
            audit_res["summary"]["matched_local_samples"],
            Value::from(2)
        );
        assert!(audit_res["summary"]["backup_min_pointee_continuity"].is_number());
        assert!(
            audit_res["summary"]["freeze_energy_ratio"]
                .as_f64()
                .expect("freeze")
                > 0.99
        );
        assert!(
            audit_res["summary"]["r_global_correlation"]
                .as_f64()
                .expect("r_global")
                >= 0.80
        );
        assert!(audit_res["digest"]["structural_indicators"]["stem_split_forensics"].is_object());
        assert!(audit_res["digest"]["perceptual_fingerprint"].is_object());
    }

    #[test]
    fn browser_project_session_rejects_path_traversal() {
        let mut sess = BrowserProjectSession::new();
        let bad_sample: Value =
            serde_json::from_str(&sess.add_sample_file("../secret/outside.wav", b"RIFF0000"))
                .expect("json");
        assert_eq!(bad_sample["ok"], Value::Bool(false));

        let bad_backup: Value =
            serde_json::from_str(&sess.add_backup_als("Samples/not_a_backup.als", b"abc", None))
                .expect("json");
        assert_eq!(bad_backup["ok"], Value::Bool(false));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn wasm_hybrid_slh_dsa_verifies_and_rejects_tampered_or_partial() {
        use fips205::slh_dsa_sha2_128s::KG as SlhKg;
        use fips205::traits::{KeyGen as _, Signer as _};

        struct TestDummyRng;
        impl fips205::RngCore for TestDummyRng {
            fn next_u32(&mut self) -> u32 {
                0
            }
            fn next_u64(&mut self) -> u64 {
                0
            }
            fn fill_bytes(&mut self, dest: &mut [u8]) {
                dest.fill(0);
            }
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fips205::RngError> {
                dest.fill(0);
                Ok(())
            }
        }
        impl fips205::CryptoRng for TestDummyRng {}

        let sk_seed = [0x11_u8; 16];
        let sk_prf = [0x22_u8; 16];
        let pk_seed = [0x33_u8; 16];
        let (pq_verifying_key, pq_signing_key) =
            SlhKg::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
        let pq_pk_hex = SlhDsaPublicKeyHex::from_bytes(pq_verifying_key.into_bytes());

        let signing_key = SigningKey::from_bytes(&[0x4A; 32]);
        let pk_hex = Ed25519PublicKeyHex::from_bytes(signing_key.verifying_key().to_bytes());
        let cert_payload = CertificatePayload {
            schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
            certificate_id: "VDAW-WASMPQTEST01".to_owned(),
            pcm_audio_blake3: Blake3Hex::from_bytes([0x12; 32]),
            als_project_tree_blake3: Blake3Hex::from_bytes([0x34; 32]),
            digest_canonical_blake3: Blake3Hex::from_bytes([0x56; 32]),
            issued_at_utc: 1_796_600_000,
            status: CertificateStatus::Valid,
            tier: CertificateTier::Gold,
            scoring_profile: ScoringProfile::HardwareOrFrozen,
            score_total: 92,
            registry_version: "2026.12.08-v5".to_owned(),
            extractor_version_sha256: Sha256Hex::from_bytes([0x78; 32]),
            engine_logic_sha256: Sha256Hex::from_bytes([0x9A; 32]),
            has_class_b_assist_mention: false,
            unclassified_plugin_count: 0,
            authority_key_id: "veridaw-wasm-pq-test".to_owned(),
            perceptual_fingerprint: None,
            craft_designation: Some(forensic_types::CraftDesignation::PureHumanCraft),
            pq_authority_key_id: None,
        };
        let mut rng = TestDummyRng;
        let msg = cert_payload.signing_message_bytes().expect("msg");
        let ed_sig = signing_key.sign(&msg);
        let pq_sig_raw = pq_signing_key
            .try_sign_with_rng(&mut rng, &msg, PQ_CTX_CERTIFICATE_V1, false)
            .expect("slh sign");
        let cert = SignedCertificateRecord {
            payload: cert_payload,
            authority_public_key: pk_hex.clone(),
            ed25519_signature: Ed25519SignatureHex::from_bytes(ed_sig.to_bytes()),
            pq_algorithm: Some(PQ_ALGORITHM_SLH_DSA_SHA2_128S.to_owned()),
            pq_authority_public_key: Some(pq_pk_hex.clone()),
            pq_signature: Some(SlhDsaSignatureHex::from_bytes(&pq_sig_raw)),
        };

        let cert_json = serde_json::to_string(&cert).expect("json");
        let ok_res: Value = serde_json::from_str(&verify_certificate_json(
            &cert_json,
            None,
            Some(pk_hex.as_str().to_owned()),
        ))
        .expect("parse");
        assert_eq!(ok_res["ok"], Value::Bool(true));
        assert_eq!(ok_res["pq_verified"], Value::Bool(true));
        assert_eq!(
            ok_res["pq_algorithm"],
            Value::from(PQ_ALGORITHM_SLH_DSA_SHA2_128S)
        );

        let mut tampered_bytes = pq_sig_raw;
        tampered_bytes[0] ^= 0xFF;
        let mut tampered_cert = cert.clone();
        tampered_cert.pq_signature = Some(SlhDsaSignatureHex::from_bytes(&tampered_bytes));
        let bad_res: Value = serde_json::from_str(&verify_certificate_json(
            &serde_json::to_string(&tampered_cert).expect("json"),
            None,
            Some(pk_hex.as_str().to_owned()),
        ))
        .expect("parse");
        assert_eq!(bad_res["ok"], Value::Bool(false));

        let mut partial_cert = cert.clone();
        partial_cert.pq_signature = None;
        let partial_res: Value = serde_json::from_str(&verify_certificate_json(
            &serde_json::to_string(&partial_cert).expect("json"),
            None,
            Some(pk_hex.as_str().to_owned()),
        ))
        .expect("parse");
        assert_eq!(partial_res["ok"], Value::Bool(false));

        // 1. Committed pq_authority_key_id prevents silent PQ downgrade when all pq_* fields stripped
        let mut committed_payload = cert.payload.clone();
        committed_payload.pq_authority_key_id = Some("veridaw-wasm-pq-id".to_owned());
        let committed_msg = committed_payload.signing_message_bytes().expect("msg");
        let committed_ed = signing_key.sign(&committed_msg);
        let committed_pq = pq_signing_key
            .try_sign_with_rng(&mut rng, &committed_msg, PQ_CTX_CERTIFICATE_V1, false)
            .expect("slh");
        let mut stripped_committed = SignedCertificateRecord {
            payload: committed_payload,
            authority_public_key: pk_hex.clone(),
            ed25519_signature: Ed25519SignatureHex::from_bytes(committed_ed.to_bytes()),
            pq_algorithm: None,
            pq_authority_public_key: None,
            pq_signature: None,
        };
        let downgrade_res: Value = serde_json::from_str(&verify_certificate_json(
            &serde_json::to_string(&stripped_committed).expect("json"),
            None,
            Some(pk_hex.as_str().to_owned()),
        ))
        .expect("parse");
        assert_eq!(downgrade_res["ok"], Value::Bool(false));

        // Build a PQ-signed revocation index containing ONLY committed_payload (NOT `cert`)
        let mut entries = BTreeMap::new();
        entries.insert(
            stripped_committed.payload.pcm_audio_blake3.clone(),
            RevocationIndexEntry {
                certificate_id: stripped_committed.payload.certificate_id.clone(),
                status: CertificateStatus::Valid,
                tier: CertificateTier::Gold,
                score_total: 92,
                updated_at_utc: 1_796_600_100,
                engine_logic_sha256: stripped_committed.payload.engine_logic_sha256.clone(),
                registry_version: "2026.12.08-v5".to_owned(),
                status_reason_code: "OK_VERIFIED_HUMAN_WORKFLOW".to_owned(),
                craft_designation: Some(forensic_types::CraftDesignation::PureHumanCraft),
            },
        );
        // Use distinct PCM key for the legacy cert so `cert` stays unindexed
        let mut legacy_cert = cert.clone();
        legacy_cert.payload.pcm_audio_blake3 = Blake3Hex::from_bytes([0xEE; 32]);
        let legacy_msg = legacy_cert.payload.signing_message_bytes().expect("msg");
        legacy_cert.ed25519_signature =
            Ed25519SignatureHex::from_bytes(signing_key.sign(&legacy_msg).to_bytes());
        legacy_cert.pq_algorithm = None;
        legacy_cert.pq_authority_public_key = None;
        legacy_cert.pq_signature = None;

        let idx_payload = StaticRevocationIndexPayload {
            schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
            index_sequence: 5,
            published_at_utc: 1_796_600_200,
            authority_key_id: "veridaw-wasm-pq-test".to_owned(),
            entries_by_pcm_blake3: entries,
            pq_authority_key_id: Some("veridaw-wasm-pq-id".to_owned()),
        };
        let idx_msg = idx_payload.signing_message_bytes().expect("idx msg");
        let idx_ed = signing_key.sign(&idx_msg);
        let idx_pq = pq_signing_key
            .try_sign_with_rng(&mut rng, &idx_msg, PQ_CTX_REVOCATION_INDEX_V1, false)
            .expect("idx slh");
        let signed_idx = StaticRevocationIndex {
            payload: idx_payload,
            authority_public_key: pk_hex.clone(),
            ed25519_signature: Ed25519SignatureHex::from_bytes(idx_ed.to_bytes()),
            pq_algorithm: Some(PQ_ALGORITHM_SLH_DSA_SHA2_128S.to_owned()),
            pq_authority_public_key: Some(pq_pk_hex.clone()),
            pq_signature: Some(SlhDsaSignatureHex::from_bytes(&idx_pq)),
        };
        let idx_json = serde_json::to_string(&signed_idx).expect("idx json");

        // 2. Unindexed legacy cert must NOT inherit pq_verified=true from index
        let unindexed_legacy: Value = serde_json::from_str(&verify_certificate_json(
            &serde_json::to_string(&legacy_cert).expect("legacy"),
            Some(idx_json.clone()),
            Some(pk_hex.as_str().to_owned()),
        ))
        .expect("parse legacy");
        assert_eq!(unindexed_legacy["ok"], Value::Bool(true));
        assert_eq!(unindexed_legacy["pq_verified"], Value::Bool(false));

        // 3. Compact #v1= committed cert with stripped pq_* passes when attested by PQ index
        let compact_ok: Value = serde_json::from_str(&verify_certificate_json(
            &serde_json::to_string(&stripped_committed).expect("stripped"),
            Some(idx_json),
            Some(pk_hex.as_str().to_owned()),
        ))
        .expect("parse compact ok");
        assert_eq!(compact_ok["ok"], Value::Bool(true));
        assert_eq!(compact_ok["pq_verified"], Value::Bool(true));

        // Suppress unused mut warning while asserting full PQ fields work with committed payload
        stripped_committed.pq_algorithm = Some(PQ_ALGORITHM_SLH_DSA_SHA2_128S.to_owned());
        stripped_committed.pq_authority_public_key = Some(pq_pk_hex);
        stripped_committed.pq_signature = Some(SlhDsaSignatureHex::from_bytes(&committed_pq));
        let full_committed: Value = serde_json::from_str(&verify_certificate_json(
            &serde_json::to_string(&stripped_committed).expect("full"),
            None,
            Some(pk_hex.as_str().to_owned()),
        ))
        .expect("parse full");
        assert_eq!(full_committed["ok"], Value::Bool(true));
        assert_eq!(full_committed["pq_verified"], Value::Bool(true));
    }

    #[test]
    fn wasm_preflight_detects_tracks_to_freeze_and_internal_sequencer() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12050" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="220"/>
    <Tracks>
      <MidiTrack Id="1">
        <Name><EffectiveName Value="Drums Sequencer"/></Name>
        <Freeze Value="false"/>
        <DeviceChain>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <AudioOutRoutings><AudioOut><Target Value="AudioOut/Master"/></AudioOut></AudioOutRoutings>
          <DeviceChain><Devices>
            <PluginDevice Id="50"><On><Manual Value="true"/></On><PluginDesc><Vst3PluginInfo><Fields.0 Value="10"/><Fields.1 Value="20"/><Fields.2 Value="30"/><Fields.3 Value="40"/></Vst3PluginInfo></PluginDesc></PluginDevice>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MidiTrack Id="2">
        <Name><EffectiveName Value="Arp Synth"/></Name>
        <Freeze Value="false"/>
        <DeviceChain>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <MidiClip Id="20" Time="0"><CurrentStart Value="0"/><CurrentEnd Value="16"/><Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes><MidiNoteEvent Time="0" Duration="1" Velocity="90"/></Notes></KeyTrack></KeyTracks></Notes></MidiClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <AudioOutRoutings><AudioOut><Target Value="AudioOut/Master"/></AudioOut></AudioOutRoutings>
          <DeviceChain><Devices>
            <Drift Id="51"><On><Manual Value="true"/></On></Drift>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MainTrack Id="99"><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume><Tempo><Manual Value="120"/></Tempo></Mixer></DeviceChain></MainTrack>
    </Tracks>
  </LiveSet>
</Ableton>"#;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, xml.as_bytes()).expect("gz");
        let als_gz = gz.finish().expect("fin");

        let pf: Value = serde_json::from_str(&preflight_ableton_als_bytes(&als_gz)).expect("pf");
        assert_eq!(pf["ok"], Value::Bool(true), "pf failed: {pf}");
        assert_eq!(
            pf["readiness"],
            Value::String("READY_STRUCTURAL_DAW".to_owned())
        );
        assert_eq!(
            pf["internal_sequencer_tracks"],
            Value::Array(vec![Value::String("Drums Sequencer".to_owned())])
        );
        let advice = pf["tracks_to_freeze"].as_array().expect("tracks_to_freeze");
        assert_eq!(advice.len(), 2);
        assert_eq!(
            advice[0]["track_name"],
            Value::String("Drums Sequencer".to_owned())
        );
        assert_eq!(
            advice[0]["reason"],
            Value::String("internal_sequencer_no_clips".to_owned())
        );
        assert_eq!(
            advice[1]["track_name"],
            Value::String("Arp Synth".to_owned())
        );
        assert_eq!(
            advice[1]["reason"],
            Value::String("unfrozen_midi_synth".to_owned())
        );
    }

    #[test]
    fn wasm_preflight_recommends_freeze_when_35pct_plus_active_tracks_are_unfrozen_synths() {
        let mut tracks_xml = String::new();
        for id in 1..=7 {
            use std::fmt::Write as _;
            let _ = write!(
                tracks_xml,
                r#"
      <MidiTrack Id="{id}">
        <Name><EffectiveName Value="Synth {id}"/></Name>
        <Freeze Value="false"/>
        <DeviceChain>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <MidiClip Id="10{id}" Time="0"><CurrentStart Value="0"/><CurrentEnd Value="16"/><Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes><MidiNoteEvent Time="0" Duration="1" Velocity="96"/></Notes></KeyTrack></KeyTracks></Notes></MidiClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <AudioOutRoutings><AudioOut><Target Value="AudioOut/Main"/></AudioOut></AudioOutRoutings>
          <DeviceChain><Devices><Drift Id="20{id}"><On><Manual Value="true"/></On></Drift></Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>"#
            );
        }
        for id in 8..=13 {
            use std::fmt::Write as _;
            let _ = write!(
                tracks_xml,
                r#"
      <AudioTrack Id="{id}">
        <Name><EffectiveName Value="Audio {id}"/></Name>
        <DeviceChain>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <AudioClip Id="30{id}" Time="0">
              <CurrentStart Value="0"/><CurrentEnd Value="16"/>
              <SampleRef><FileRef><RelativePath Value="Samples/Recorded/audio_stem.wav"/></FileRef>
                <DefaultDuration Value="44100"/><DefaultSampleRate Value="44100"/>
              </SampleRef>
            </AudioClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <AudioOutRoutings><AudioOut><Target Value="AudioOut/Main"/></AudioOut></AudioOutRoutings>
        </DeviceChain>
      </AudioTrack>"#
            );
        }

        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="11.2_11200" Creator="Ableton Live 11.2">
  <LiveSet>
    <NextPointeeId Value="400"/>
    <Tracks>{tracks_xml}</Tracks>
    <MainTrack Id="99"><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume><Tempo><Manual Value="120"/></Tempo></Mixer></DeviceChain></MainTrack>
  </LiveSet>
</Ableton>"#
        );
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, xml.as_bytes()).expect("gz");
        let als_gz = gz.finish().expect("fin");

        let pf: Value = serde_json::from_str(&preflight_ableton_als_bytes(&als_gz)).expect("pf");
        assert_eq!(pf["ok"], Value::Bool(true), "pf failed: {pf}");
        assert_eq!(pf["active_midi_tracks"], Value::from(7));
        assert_eq!(pf["active_audio_tracks"], Value::from(6));
        assert_eq!(
            pf["readiness"],
            Value::String("READY_STRUCTURAL_DAW".to_owned())
        );
    }

    #[test]
    fn browser_project_session_supports_exported_stems_and_zero_manipulation_midi() {
        let stem1_sample = |t: f64| -> f64 {
            let env = if (t * 2.0) % 2.0 < 0.4 { 0.7 } else { 0.04 };
            env * (2.0 * PI * 330.0 * t).sin() * 14_000.0
        };
        let stem2_sample = |t: f64| -> f64 {
            let env = if (t * 2.0 + 1.0) % 2.0 < 0.5 {
                0.65
            } else {
                0.03
            };
            env * (2.0 * PI * 110.0 * t).sin() * 12_000.0
        };
        let wav_stem1 = build_test_mono_wav(44_100, 4, &stem1_sample);
        let wav_stem2 = build_test_mono_wav(44_100, 4, &stem2_sample);
        let wav_master =
            build_test_mono_wav(44_100, 4, &|t| 0.9 * (stem1_sample(t) + stem2_sample(t)));

        let mut sess = BrowserProjectSession::new();
        assert_eq!(
            serde_json::from_str::<Value>(&sess.add_stem_file("stems/01_synth.wav", &wav_stem1))
                .expect("s1")["ok"],
            Value::Bool(true)
        );
        assert_eq!(
            serde_json::from_str::<Value>(&sess.add_stem_file("stems/02_bass.wav", &wav_stem2))
                .expect("s2")["ok"],
            Value::Bool(true)
        );
        let pf: Value = serde_json::from_str(
            &sess.set_main_als(&build_two_stem_als_fixture(200), Some(1_764_505_000.0)),
        )
        .expect("pf");
        assert_eq!(
            pf["readiness"],
            Value::String("READY_STEMS_GOLD".to_owned())
        );
        assert_eq!(pf["detected_stems_count"], Value::from(2));

        let reg_bin = std::fs::read(data_dir().join("plugins_registry.bin")).expect("read reg");
        let audit_res: Value = serde_json::from_str(&sess.finalize_audit_json(
            &wav_master,
            &reg_bin,
            Some(1_764_600_000.0),
        ))
        .expect("audit");
        assert_eq!(audit_res["ok"], Value::Bool(true));
        assert_eq!(audit_res["summary"]["exported_stems_count"], Value::from(2));
        assert_eq!(
            audit_res["summary"]["predicted_profile"],
            Value::String("STEMS_OR_FROZEN_GOLD".to_owned())
        );
        assert!(
            audit_res["summary"]["r_global_correlation"]
                .as_f64()
                .expect("r")
                >= 0.85
        );
        assert!(audit_res["digest"]["log_rms_r_global"].is_number());
    }

    #[test]
    fn browser_project_session_supports_tap_witness_and_rejects_tamper() {
        let sample_fn = |t: f64| -> f64 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let env = if ((t * 2.0) as u64).is_multiple_of(3) {
                0.85
            } else {
                0.18
            };
            env * (0.5 * (2.0 * PI * 90.0 * t).sin()
                + 0.3 * (2.0 * PI * 680.0 * t).sin()
                + 0.2 * (2.0 * PI * 6500.0 * t).sin())
                * 14_000.0
        };
        let wav_master = build_test_mono_wav(44_100, 16, &sample_fn);
        let tap_mono: Vec<f64> = (0..(48_000 * 16))
            .map(|i| {
                let t = f64::from(i) / 48_000.0;
                sample_fn(t) / 14_000.0
            })
            .collect();
        let witness = dsp_extractor::build_tap_witness_from_pcm(
            &tap_mono,
            48_000,
            "Ableton Live",
            "AU",
            "offline_bounce",
            120.0,
            120.0,
            32.0,
            1.0,
            &"77".repeat(32),
        )
        .expect("build tap witness");
        let witness_json = serde_json::to_string(&witness).expect("serialize witness");

        let mut sess = BrowserProjectSession::new();
        let ack: Value =
            serde_json::from_str(&sess.set_tap_witness_json(&witness_json)).expect("tap ack");
        assert_eq!(ack["ok"], Value::Bool(true));

        let mut tampered_w = witness;
        tampered_w.band1_log_rms[0] = -1.23;
        let bad_ack: Value = serde_json::from_str(
            &sess.set_tap_witness_json(&serde_json::to_string(&tampered_w).expect("ser bad")),
        )
        .expect("bad ack");
        assert_eq!(bad_ack["ok"], Value::Bool(false));

        let pf: Value = serde_json::from_str(
            &sess.set_main_als(&build_two_stem_als_fixture(200), Some(1_764_505_000.0)),
        )
        .expect("pf");
        assert_eq!(pf["readiness"], Value::String("READY_TAP_GOLD".to_owned()));
        assert_eq!(pf["tap_witness_detected"], Value::Bool(true));

        let reg_bin = std::fs::read(data_dir().join("plugins_registry.bin")).expect("read reg");
        let audit_res: Value = serde_json::from_str(&sess.finalize_audit_json(
            &wav_master,
            &reg_bin,
            Some(1_764_600_000.0),
        ))
        .expect("audit");
        assert_eq!(audit_res["ok"], Value::Bool(true));
        assert_eq!(
            audit_res["summary"]["predicted_profile"],
            Value::String("master_tap_witness".to_owned())
        );
        assert!(
            audit_res["summary"]["tap_r_global"]
                .as_f64()
                .expect("tap_r_global")
                >= 0.90
        );
        assert_eq!(
            audit_res["digest"]["structural_indicators"]["tap_witness_present"],
            Value::Bool(true)
        );
    }
}
