use std::collections::BTreeSet;
use std::io::Cursor;
use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};
use fips205::slh_dsa_sha2_128s::PublicKey as SlhPublicKey;
use fips205::traits::{SerDes as _, Verifier as _};
use forensic_types::{
    ActivePluginSignature, Blake3Hex, Ed25519PublicKeyHex, Ed25519SignatureHex, NormalizedSession,
    PQ_ALGORITHM_SLH_DSA_SHA2_128S, PQ_CTX_CERTIFICATE_V1, PQ_CTX_REGISTRY_V1,
    PQ_CTX_REVOCATION_INDEX_V1, PluginClass, PluginClassificationSummary, SignedCertificateRecord,
    SignedPluginsRegistry, SlhDsaPublicKeyHex, SlhDsaSignatureHex, StaticRevocationIndex,
    TrackKind, compute_salted_plugin_hash,
};

use crate::atomic_io::read_file_bytes;
use crate::error::AuditorError;

/// Magic header identifying binary `CBOR`-encoded Strate B `plugins_registry.bin` files.
pub const REGISTRY_BIN_MAGIC: &[u8; 8] = b"VDAWREG1";

/// Pinned production authority `Ed25519` public key (`veridaw-auth-2026-v1`).
pub const PINNED_AUTHORITY_PUBLIC_KEY_HEX: &str =
    "9112e9066267efb2277fac8a40cfab001aac4c63c92a5031597e0fe23c7c6b4d";

/// Pinned production post-quantum authority key identifier (`SLH-DSA-SHA2-128s`, NIST FIPS 205).
pub const PINNED_PQ_AUTHORITY_KEY_ID: &str = "veridaw-pq-2026-v1";

/// Pinned production post-quantum `SLH-DSA-SHA2-128s` public key (`veridaw-pq-2026-v1`).
pub const PINNED_PQ_AUTHORITY_PUBLIC_KEY_HEX: &str =
    "09abfe1d3d4251fb7a076850f1a3f6e9f8339ca73ced78f144f09b85214d7e6f";

/// Parses the pinned production `VeriDAW` authority `Ed25519` public key.
pub fn pinned_authority_pubkey() -> Result<Ed25519PublicKeyHex, AuditorError> {
    Ok(Ed25519PublicKeyHex::parse(PINNED_AUTHORITY_PUBLIC_KEY_HEX)?)
}

/// Parses the pinned production `VeriDAW` post-quantum `SLH-DSA-SHA2-128s` public key.
pub fn pinned_pq_authority_pubkey() -> Result<SlhDsaPublicKeyHex, AuditorError> {
    Ok(SlhDsaPublicKeyHex::parse(
        PINNED_PQ_AUTHORITY_PUBLIC_KEY_HEX,
    )?)
}

/// Performs strict `Ed25519` signature verification using `VerifyingKey::verify_strict`.
pub fn verify_ed25519_strict(
    public_key: &Ed25519PublicKeyHex,
    message: &[u8],
    signature: &Ed25519SignatureHex,
) -> Result<(), AuditorError> {
    let pk_bytes = public_key.to_bytes();
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|err| {
        AuditorError::CertificateVerificationFailed(format!("invalid Ed25519 public key: {err}"))
    })?;
    let sig = Signature::from_bytes(&signature.to_bytes());
    vk.verify_strict(message, &sig)
        .map_err(|err| AuditorError::CertificateVerificationFailed(err.to_string()))
}

/// Performs strict NIST FIPS 205 `SLH-DSA-SHA2-128s` verification.
pub fn verify_slh_dsa_strict(
    public_key: &SlhDsaPublicKeyHex,
    message: &[u8],
    context: &[u8],
    signature: &SlhDsaSignatureHex,
) -> Result<(), AuditorError> {
    let pk = SlhPublicKey::try_from_bytes(public_key.to_bytes()).map_err(|err| {
        AuditorError::CertificateVerificationFailed(format!("invalid SLH-DSA public key: {err}"))
    })?;
    let sig_bytes = signature.to_bytes();
    if !pk.verify(message, &sig_bytes, context) {
        return Err(AuditorError::CertificateVerificationFailed(
            "SLH-DSA-SHA2-128s hybrid verification failed".to_owned(),
        ));
    }
    Ok(())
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
    expected_authority_pubkey: Option<&Ed25519PublicKeyHex>,
    message: &[u8],
    context: &[u8],
) -> Result<(), AuditorError> {
    if let Some(req_id) = required_pq_key_id {
        if req_id.trim().is_empty() {
            return Err(AuditorError::CertificateVerificationFailed(
                "payload commits to an empty pq_authority_key_id".to_owned(),
            ));
        }
        if !has_complete {
            return Err(AuditorError::CertificateVerificationFailed(
                "post-quantum downgrade detected: payload commits to pq_authority_key_id but SLH-DSA signature is missing".to_owned(),
            ));
        }
    }
    if require_pinned_pq
        && expected_authority_pubkey
            .is_some_and(|ed| ed.as_str() == PINNED_AUTHORITY_PUBLIC_KEY_HEX)
        && !has_complete
    {
        return Err(AuditorError::CertificateVerificationFailed(
            "post-quantum downgrade detected: pinned production Strate B artifact requires SLH-DSA-SHA2-128s signature".to_owned(),
        ));
    }
    if !has_any {
        return Ok(());
    }
    if !has_complete {
        return Err(AuditorError::CertificateVerificationFailed(
            "incomplete hybrid post-quantum signature fields".to_owned(),
        ));
    }
    let Some(alg) = pq_algorithm else {
        return Err(AuditorError::CertificateVerificationFailed(
            "missing pq_algorithm".to_owned(),
        ));
    };
    if alg != PQ_ALGORITHM_SLH_DSA_SHA2_128S {
        return Err(AuditorError::CertificateVerificationFailed(format!(
            "unsupported pq_algorithm '{alg}'"
        )));
    }
    let Some(pk_hex) = pq_public_key else {
        return Err(AuditorError::CertificateVerificationFailed(
            "missing pq_authority_public_key".to_owned(),
        ));
    };
    let Some(sig_hex) = pq_signature else {
        return Err(AuditorError::CertificateVerificationFailed(
            "missing pq_signature".to_owned(),
        ));
    };
    if expected_authority_pubkey.is_some_and(|ed| ed.as_str() == PINNED_AUTHORITY_PUBLIC_KEY_HEX)
        && pk_hex.as_str() != PINNED_PQ_AUTHORITY_PUBLIC_KEY_HEX
    {
        return Err(AuditorError::CertificateVerificationFailed(
            "pq_authority_public_key does not match pinned VeriDAW PQ key".to_owned(),
        ));
    }
    verify_slh_dsa_strict(pk_hex, message, context, sig_hex)
}

/// Loads a `.json` or binary (`VDAWREG1` + `CBOR`) salted plugin registry and verifies its signatures.
pub fn load_and_verify_registry(
    path: &Path,
    expected_authority_pubkey: Option<&Ed25519PublicKeyHex>,
) -> Result<SignedPluginsRegistry, AuditorError> {
    let bytes = read_file_bytes(path)?;
    let registry: SignedPluginsRegistry = if bytes.starts_with(REGISTRY_BIN_MAGIC) {
        ciborium::from_reader(Cursor::new(&bytes[REGISTRY_BIN_MAGIC.len()..]))
            .map_err(|err| AuditorError::Cbor(err.to_string()))?
    } else {
        serde_json::from_slice(&bytes)?
    };

    if let Some(expected) = expected_authority_pubkey
        && &registry.authority_public_key != expected
    {
        return Err(AuditorError::RegistryVerificationFailed(
            "registry authority_public_key does not match expected public key".to_owned(),
        ));
    }

    let msg = registry.payload.signing_message_bytes()?;
    verify_ed25519_strict(
        &registry.authority_public_key,
        &msg,
        &registry.ed25519_signature,
    )
    .map_err(|err| AuditorError::RegistryVerificationFailed(err.to_string()))?;
    verify_optional_pq_fields(
        registry.has_any_pq_field(),
        registry.has_complete_pq_signature(),
        registry.pq_algorithm.as_deref(),
        registry.pq_authority_public_key.as_ref(),
        registry.pq_signature.as_ref(),
        registry.payload.pq_authority_key_id.as_deref(),
        true,
        expected_authority_pubkey,
        &msg,
        PQ_CTX_REGISTRY_V1,
    )
    .map_err(|err| AuditorError::RegistryVerificationFailed(err.to_string()))?;
    let _ = registry.payload.salt_bytes()?;

    Ok(registry)
}

/// Strictly verifies a countersigned [`SignedCertificateRecord`] (`Ed25519` + optional `SLH-DSA`).
pub fn verify_signed_certificate(
    cert: &SignedCertificateRecord,
    expected_authority_pubkey: Option<&Ed25519PublicKeyHex>,
) -> Result<(), AuditorError> {
    if let Some(expected) = expected_authority_pubkey
        && &cert.authority_public_key != expected
    {
        return Err(AuditorError::CertificateVerificationFailed(
            "certificate authority_public_key does not match expected public key".to_owned(),
        ));
    }
    let msg = cert.payload.signing_message_bytes()?;
    verify_ed25519_strict(&cert.authority_public_key, &msg, &cert.ed25519_signature)?;
    verify_optional_pq_fields(
        cert.has_any_pq_field(),
        cert.has_complete_pq_signature(),
        cert.pq_algorithm.as_deref(),
        cert.pq_authority_public_key.as_ref(),
        cert.pq_signature.as_ref(),
        cert.payload.pq_authority_key_id.as_deref(),
        false,
        expected_authority_pubkey,
        &msg,
        PQ_CTX_CERTIFICATE_V1,
    )
}

/// Strictly verifies a signed [`StaticRevocationIndex`] (`Ed25519` + optional `SLH-DSA`).
pub fn verify_revocation_index(
    index: &StaticRevocationIndex,
    expected_authority_pubkey: Option<&Ed25519PublicKeyHex>,
) -> Result<(), AuditorError> {
    if let Some(expected) = expected_authority_pubkey
        && &index.authority_public_key != expected
    {
        return Err(AuditorError::CertificateVerificationFailed(
            "revocation index authority_public_key does not match expected public key".to_owned(),
        ));
    }
    let msg = index.payload.signing_message_bytes()?;
    verify_ed25519_strict(&index.authority_public_key, &msg, &index.ed25519_signature)?;
    verify_optional_pq_fields(
        index.has_any_pq_field(),
        index.has_complete_pq_signature(),
        index.pq_algorithm.as_deref(),
        index.pq_authority_public_key.as_ref(),
        index.pq_signature.as_ref(),
        index.payload.pq_authority_key_id.as_deref(),
        true,
        expected_authority_pubkey,
        &msg,
        PQ_CTX_REVOCATION_INDEX_V1,
    )
}

/// Classifies active, auxiliary, and backup-historical session plugins offline against a verified
/// salted [`SignedPluginsRegistry`].
pub fn classify_session_plugins(
    session: &NormalizedSession,
    registry: &SignedPluginsRegistry,
) -> Result<(PluginClassificationSummary, Vec<String>), AuditorError> {
    let salt = registry.payload.salt_bytes()?;
    let mut count_a = 0_u32;
    let mut count_b = 0_u32;
    let mut count_b_comp = 0_u32;
    let mut count_c = 0_u32;
    let mut class_b_hashes = BTreeSet::<Blake3Hex>::new();
    let mut class_b_comp_hashes = BTreeSet::<Blake3Hex>::new();
    let mut comp_tracks = BTreeSet::<u32>::new();
    let mut unclassified = BTreeSet::<String>::new();

    for sig in &session.active_plugins {
        match registry.payload.lookup_canonical_uid(&sig.canonical_uid)? {
            Some(PluginClass::ClassA) => count_a = count_a.saturating_add(1),
            Some(PluginClass::ClassB) => {
                count_b = count_b.saturating_add(1);
                class_b_hashes.insert(compute_salted_plugin_hash(&salt, &sig.canonical_uid));
            }
            Some(PluginClass::ClassBComp) => {
                count_b_comp = count_b_comp.saturating_add(1);
                comp_tracks.insert(sig.track_index);
                class_b_comp_hashes.insert(compute_salted_plugin_hash(&salt, &sig.canonical_uid));
            }
            Some(PluginClass::ClassC) => count_c = count_c.saturating_add(1),
            None => {
                unclassified.insert(sig.canonical_uid.clone());
            }
        }
    }

    let mut hist_b = 0_u32;
    let mut hist_b_comp = 0_u32;
    let mut hist_c = 0_u32;
    for uid in &session.historical_and_aux_plugin_uids {
        match registry.payload.lookup_canonical_uid(uid)? {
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

    let summary = PluginClassificationSummary {
        class_a_count: count_a,
        class_b_count: count_b,
        class_c_count: count_c,
        class_b_salted_hashes: class_b_hashes.into_iter().collect(),
        class_b_comp_count: count_b_comp,
        class_b_comp_salted_hashes: class_b_comp_hashes.into_iter().collect(),
        historical_class_b_count: hist_b,
        historical_class_b_comp_count: hist_b_comp,
        historical_class_c_count: hist_c,
        class_b_comp_track_ratio_bp,
    };
    Ok((summary, unclassified.into_iter().collect()))
}

/// Classifies active session plugins offline against a verified salted [`SignedPluginsRegistry`].
pub fn classify_active_plugins(
    plugins: &[ActivePluginSignature],
    registry: &SignedPluginsRegistry,
) -> Result<(PluginClassificationSummary, Vec<String>), AuditorError> {
    let salt = registry.payload.salt_bytes()?;
    let mut count_a = 0_u32;
    let mut count_b = 0_u32;
    let mut count_b_comp = 0_u32;
    let mut count_c = 0_u32;
    let mut class_b_hashes = BTreeSet::<Blake3Hex>::new();
    let mut class_b_comp_hashes = BTreeSet::<Blake3Hex>::new();
    let mut unclassified = BTreeSet::<String>::new();

    for sig in plugins {
        match registry.payload.lookup_canonical_uid(&sig.canonical_uid)? {
            Some(PluginClass::ClassA) => count_a = count_a.saturating_add(1),
            Some(PluginClass::ClassB) => {
                count_b = count_b.saturating_add(1);
                class_b_hashes.insert(compute_salted_plugin_hash(&salt, &sig.canonical_uid));
            }
            Some(PluginClass::ClassBComp) => {
                count_b_comp = count_b_comp.saturating_add(1);
                class_b_comp_hashes.insert(compute_salted_plugin_hash(&salt, &sig.canonical_uid));
            }
            Some(PluginClass::ClassC) => count_c = count_c.saturating_add(1),
            None => {
                unclassified.insert(sig.canonical_uid.clone());
            }
        }
    }

    let summary = PluginClassificationSummary {
        class_a_count: count_a,
        class_b_count: count_b,
        class_c_count: count_c,
        class_b_salted_hashes: class_b_hashes.into_iter().collect(),
        class_b_comp_count: count_b_comp,
        class_b_comp_salted_hashes: class_b_comp_hashes.into_iter().collect(),
        historical_class_b_count: 0,
        historical_class_b_comp_count: 0,
        historical_class_c_count: 0,
        class_b_comp_track_ratio_bp: 0,
    };
    Ok((summary, unclassified.into_iter().collect()))
}
