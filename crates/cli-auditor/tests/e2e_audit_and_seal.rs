#![forbid(unsafe_code)]

//! End-to-end offline audit -> Ed25519 certificate -> C2PA JUMBF sealing -> tamper/revocation check.

use std::collections::BTreeMap;
use std::f64::consts::PI;
use std::fmt::Write as _;
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use c2pa::assertions::DigitalSourceType;
use c2pa::{Builder, BuilderIntent, SigningAlg, create_signer};
use cli_auditor::{
    AuditProjectRequest, AuditorError, PreflightRecommendation, audit_ableton_project,
    inspect_sealed_audio, pinned_authority_pubkey, preflight_ableton_project,
    seal_master_with_c2pa, write_file_atomic,
};
use ed25519_dalek::{Signer as _, SigningKey};
use flate2::Compression;
use flate2::write::GzEncoder;
use forensic_types::{
    CertificatePayload, CertificateStatus, CertificateTier, Ed25519PublicKeyHex,
    Ed25519SignatureHex, FORENSIC_SCHEMA_VERSION, RevocationIndexEntry, ScoringProfile, Sha256Hex,
    SignedCertificateRecord, StaticRevocationIndex, StaticRevocationIndexPayload,
};
use hound::{SampleFormat, WavSpec, WavWriter};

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

fn public_workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("veridaw-public root")
        .to_path_buf()
}

fn gzip_compress(xml: &str) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(xml.as_bytes()).expect("gzip write");
    enc.finish().expect("gzip finish")
}

fn encode_wav_i16(samples: &[i16], sample_rate_hz: u32) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    let spec = WavSpec {
        channels: 1,
        sample_rate: sample_rate_hz,
        bits_per_sample: 16,
        sample_format: SampleFormat::Int,
    };
    {
        let mut w = WavWriter::new(&mut cursor, spec).expect("wav writer");
        for &s in samples {
            w.write_sample(s).expect("write sample");
        }
        w.finalize().expect("finalize wav");
    }
    cursor.into_inner()
}

fn append_bext_chunk(wav: &[u8], date: &[u8; 10], time: [u8; 8]) -> Vec<u8> {
    let mut payload = vec![0_u8; 602];
    payload[0..14].copy_from_slice(b"VeriDAW Export");
    payload[320..330].copy_from_slice(date);
    payload[330..338].copy_from_slice(&time);
    payload[346..348].copy_from_slice(&1_u16.to_le_bytes());
    payload[348] = 0xAA;

    let mut out = wav.to_vec();
    out.extend_from_slice(b"bext");
    let len_u32 = u32::try_from(payload.len()).expect("len u32");
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(&payload);
    let riff_size = u32::try_from(out.len() - 8).expect("riff len u32");
    out[4..8].copy_from_slice(&riff_size.to_le_bytes());
    out
}

fn build_aperiodic_multiband_samples(duration_sec: f64, rate: u32) -> Vec<i16> {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let total = (duration_sec * f64::from(rate)).round() as usize;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let num_blocks = ((duration_sec * 2.0).ceil() as usize).max(1);
    let mut rng = 0x4455_6677_8899_AABB_u64;
    let mut gates = Vec::with_capacity(num_blocks);
    for _ in 0..num_blocks {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let low = if rng % 3 == 0 { 1.0 } else { 0.05 };
        let mid = if (rng >> 8) % 2 == 0 { 1.0 } else { 0.05 };
        let high = if (rng >> 16) % 5 < 2 { 1.0 } else { 0.05 };
        gates.push((low, mid, high));
    }

    let mut out = Vec::with_capacity(total);
    for i in 0..total {
        #[allow(clippy::cast_precision_loss)]
        let t = (i as f64) / f64::from(rate);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let b = ((t * 2.0).floor() as usize).min(num_blocks - 1);
        let (gl, gm, gh) = gates[b];
        let val = gl * (2.0 * PI * 75.0 * t).sin()
            + gm * (2.0 * PI * 650.0 * t).sin()
            + gh * (2.0 * PI * 7500.0 * t).sin();
        #[allow(clippy::cast_possible_truncation)]
        let sample = (val * 6000.0).round() as i16;
        out.push(sample);
    }
    out
}

fn build_synthetic_live12_xml(include_unclassified: bool, note_count: usize) -> String {
    let f0_dead = i32::from_ne_bytes(0xdead_0001_u32.to_ne_bytes());
    let f1_zero = 0_i32;
    let extra_unknown = if include_unclassified {
        format!(
            r#"<PluginDevice><On><Manual Value="true"/></On><PluginDesc><Vst3PluginInfo><Uid><Fields.0 Value="{f0_dead}"/><Fields.1 Value="{f1_zero}"/><Fields.2 Value="{f1_zero}"/><Fields.3 Value="1"/></Uid></Vst3PluginInfo></PluginDesc></PluginDevice>"#
        )
    } else {
        String::new()
    };

    let mut notes = String::new();
    for i in 0..note_count {
        let vel = 72 + (i % 40);
        let _ = write!(
            notes,
            r#"<MidiNoteEvent Time="{i}.0" Duration="0.5" Velocity="{vel}" OffVelocity="60" VelocityDeviation="1.5" IsEnabled="true"/>"#
        );
    }

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="7" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="400"/>
    <Tracks>
      <MidiTrack Id="1">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="0.02"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <MidiClip Id="10" Time="0"><CurrentStart Value="0"/><CurrentEnd Value="48"/>
              <Loop><LoopStart Value="0"/><LoopEnd Value="48"/></Loop>
              <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>{notes}</Notes></KeyTrack></KeyTracks></Notes>
            </MidiClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <DeviceChain><Devices>
            <Drift><On><Manual Value="true"/></On><Pointee Id="20"/></Drift>
            <PluginDevice><On><Manual Value="true"/></On><PluginDesc><VstPluginInfo>
              <UniqueId Value="1296652354"/>
              <Buffer>01 02 03 04</Buffer>
            </VstPluginInfo></PluginDesc></PluginDevice>
            {extra_unknown}
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <AudioTrack Id="2">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer>
            <TakeLanes><TakeLanes><TakeLane Id="0"><ClipSlotList/></TakeLane></TakeLanes></TakeLanes>
            <ClipTimeable><ArrangerAutomation><Events>
              <AudioClip Id="30" Time="0">
                <CurrentStart Value="0"/><CurrentEnd Value="48"/>
                <SampleRef><FileRef><RelativePath Value="Samples/Recorded/take1.wav"/></FileRef>
                  <DefaultDuration Value="1058400"/><DefaultSampleRate Value="44100"/>
                </SampleRef>
              </AudioClip>
            </Events></ArrangerAutomation></ClipTimeable>
          </MainSequencer>
        </DeviceChain>
      </AudioTrack>
    </Tracks>
    <MainTrack>
      <DeviceChain>
        <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
        <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume><Tempo><Manual Value="120.0"/><AutomationTarget Id="80"/></Tempo></Mixer>
      </DeviceChain>
    </MainTrack>
  </LiveSet>
</Ableton>"#
    )
}

#[allow(clippy::too_many_lines)]
fn verify_c2pa_seal_and_revocation(
    digest: &forensic_types::ForensicDigest,
    master_wav: &[u8],
    master_samples: &[i16],
    rate: u32,
) {
    let signing_key = SigningKey::from_bytes(&[0x5A; 32]);
    let pk_hex = Ed25519PublicKeyHex::from_bytes(signing_key.verifying_key().to_bytes());
    let cert_payload = CertificatePayload {
        schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
        certificate_id: "VDAW-E2ETEST00000001".to_owned(),
        pcm_audio_blake3: digest.pcm_audio_blake3.clone(),
        als_project_tree_blake3: digest.als_project_tree_blake3.clone(),
        digest_canonical_blake3: digest.canonical_digest_blake3().expect("digest hash"),
        issued_at_utc: 1_764_000_050,
        status: CertificateStatus::Valid,
        tier: CertificateTier::Silver,
        scoring_profile: ScoringProfile::Standard,
        score_total: 88,
        registry_version: digest.registry_version.clone(),
        extractor_version_sha256: digest.extractor_version_sha256.clone(),
        engine_logic_sha256: Sha256Hex::from_bytes(*blake3::hash(b"test-logic").as_bytes()),
        has_class_b_assist_mention: true,
        unclassified_plugin_count: 1,
        authority_key_id: "veridaw-e2e-test-key".to_owned(),
        perceptual_fingerprint: digest.perceptual_fingerprint.clone(),
        craft_designation: None,
        pq_authority_key_id: None,
    };
    let sig = signing_key.sign(&cert_payload.signing_message_bytes().expect("cert msg"));
    let cert = SignedCertificateRecord {
        payload: cert_payload,
        authority_public_key: pk_hex.clone(),
        ed25519_signature: Ed25519SignatureHex::from_bytes(sig.to_bytes()),
        pq_algorithm: None,
        pq_authority_public_key: None,
        pq_signature: None,
    };

    let sealed_wav = seal_master_with_c2pa(
        master_wav,
        dsp_extractor::AudioContainerHint::Wav,
        &cert,
        SYNTHETIC_C2PA_CERT_CHAIN_PEM,
        SYNTHETIC_C2PA_PRIVATE_KEY_PEM,
        SigningAlg::Ed25519,
        Some(&pk_hex),
    )
    .expect("seal wav with c2pa");

    let verified = inspect_sealed_audio(
        &sealed_wav,
        dsp_extractor::AudioContainerHint::Wav,
        Some(&pk_hex),
        None,
    )
    .expect("verify sealed wav");
    assert_eq!(verified.pcm_audio_blake3, digest.pcm_audio_blake3);
    assert_eq!(verified.effective_status, CertificateStatus::Valid);
    assert!(
        verified.c2pa_envelope_valid,
        "expected intact outer C2PA envelope (state={})",
        verified.c2pa_validation_state
    );

    let mut map = BTreeMap::new();
    map.insert(
        digest.pcm_audio_blake3.clone(),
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
    let rev_index = StaticRevocationIndex {
        payload: idx_payload,
        authority_public_key: pk_hex.clone(),
        ed25519_signature: Ed25519SignatureHex::from_bytes(idx_sig.to_bytes()),
        pq_algorithm: None,
        pq_authority_public_key: None,
        pq_signature: None,
    };

    let rev_report = inspect_sealed_audio(
        &sealed_wav,
        dsp_extractor::AudioContainerHint::Wav,
        Some(&pk_hex),
        Some(&rev_index),
    )
    .expect("verify against revocation index");
    assert_eq!(rev_report.effective_status, CertificateStatus::Revoked);
    assert_eq!(
        rev_report.status_reason_code.as_deref(),
        Some("VETO_CLASS_C_PLUGIN")
    );

    let mut tampered = master_samples.to_vec();
    tampered[25_000] ^= 1;
    let tampered_wav = encode_wav_i16(&tampered, rate);
    assert!(matches!(
        seal_master_with_c2pa(
            &tampered_wav,
            dsp_extractor::AudioContainerHint::Wav,
            &cert,
            SYNTHETIC_C2PA_CERT_CHAIN_PEM,
            SYNTHETIC_C2PA_PRIVATE_KEY_PEM,
            SigningAlg::Ed25519,
            Some(&pk_hex),
        ),
        Err(AuditorError::PcmHashMismatch { .. })
    ));
}

#[test]
fn e2e_project_audit_c2pa_seal_and_revocation_tamper_detection() {
    let dir = std::env::temp_dir().join(format!("veridaw_e2e_cli_{}", std::process::id()));
    let project_dir = dir.join("e2e_ableton_project");
    let backup_dir = project_dir.join("Backup");
    let samples_dir = project_dir.join("Samples").join("Recorded");
    fs::create_dir_all(&backup_dir).expect("mkdir backup");
    fs::create_dir_all(&samples_dir).expect("mkdir samples");

    let rate = 44_100_u32;
    let take_samples = build_aperiodic_multiband_samples(24.0, rate);
    let take_wav = append_bext_chunk(
        &encode_wav_i16(&take_samples, rate),
        b"2026-11-24",
        *b"11:00:00",
    );
    write_file_atomic(&samples_dir.join("take1.wav"), &take_wav).expect("write take1");

    // Master shifted by +2.50 s of leading silence relative to Arrangement.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let lead_zeros = vec![0_i16; (2.50 * f64::from(rate)).round() as usize];
    let mut master_samples = lead_zeros;
    master_samples.extend_from_slice(&take_samples);
    let master_wav = encode_wav_i16(&master_samples, rate);
    let master_path = dir.join("master_export.wav");
    write_file_atomic(&master_path, &master_wav).expect("write master");

    write_file_atomic(
        &project_dir.join("Session.als"),
        &gzip_compress(&build_synthetic_live12_xml(true, 12)),
    )
    .expect("write main als");
    for (suffix, notes) in [
        ("2026-11-24 100000", 4_usize),
        ("2026-11-24 103000", 16_usize),
        ("2026-11-24 110000", 12_usize),
    ] {
        let name = format!("Session [{suffix}].als");
        write_file_atomic(
            &backup_dir.join(name),
            &gzip_compress(&build_synthetic_live12_xml(false, notes)),
        )
        .expect("write backup als");
    }

    let root = public_workspace_root();
    let req = AuditProjectRequest {
        project_dir,
        als_file: None,
        master_audio: master_path,
        registry_path: root.join("data").join("plugins_registry.bin"),
        expected_authority_pubkey: Some(pinned_authority_pubkey().expect("pinned pk")),
        audit_timestamp_utc: 1_764_000_000,
        resolve_external_samples: false,
        stems_dir: None,
        tap_file: None,
    };

    let output = audit_ableton_project(&req).expect("run offline audit");
    assert!(
        output.digest.r_global_correlation > 0.90,
        "expected R_global > 0.90, got {}",
        output.digest.r_global_correlation
    );
    assert_eq!(output.digest.structural_indicators.backup_snapshot_count, 3);
    assert!(
        output
            .digest
            .structural_indicators
            .backup_non_monotonic_steps
            >= 1
    );
    assert_eq!(
        output.digest.structural_indicators.valid_bwf_recorded_count,
        1
    );
    assert!(output.digest.plugin_classification.class_a_count >= 1);
    assert_eq!(output.digest.plugin_classification.class_b_count, 1);
    assert_eq!(
        output.digest.unclassified_plugin_uids,
        vec!["vst3:dead0001-00000000-00000000-00000001".to_owned()]
    );
    assert!(
        output.canonical_json_bytes.len() < 16_384,
        "digest json {} exceeds 16 KiB",
        output.canonical_json_bytes.len()
    );

    verify_c2pa_seal_and_revocation(&output.digest, &master_wav, &master_samples, rate);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn resolve_external_samples_detects_c2pa_generative_audio_and_leaks_zero_paths() {
    let dir = std::env::temp_dir().join(format!("veridaw_ext_c2pa_{}", std::process::id()));
    let project_dir = dir.join("studio_song_sandbox");
    let ext_dir = dir.join("SecretExternalLibrary");
    fs::create_dir_all(&project_dir).expect("mkdir proj");
    fs::create_dir_all(&ext_dir).expect("mkdir ext");

    let rate = 44_100_u32;
    let take_samples = build_aperiodic_multiband_samples(10.0, rate);
    let raw_ext_wav = encode_wav_i16(&take_samples, rate);

    // Embed an AI C2PA manifest inside the external WAV outside `project_dir`.
    let mut builder = Builder::default();
    builder.set_intent(BuilderIntent::Create(
        DigitalSourceType::TrainedAlgorithmicMedia,
    ));
    let signer = create_signer::from_keys(
        SYNTHETIC_C2PA_CERT_CHAIN_PEM,
        SYNTHETIC_C2PA_PRIVATE_KEY_PEM,
        SigningAlg::Ed25519,
        None,
    )
    .expect("signer");
    let mut src = Cursor::new(raw_ext_wav);
    let mut signed_ext = Cursor::new(Vec::new());
    builder
        .sign(signer.as_ref(), "audio/wav", &mut src, &mut signed_ext)
        .expect("sign c2pa");
    let ext_wav_path = ext_dir.join("SunoHiddenStemSample.wav");
    write_file_atomic(&ext_wav_path, signed_ext.get_ref()).expect("write ext wav");

    let master_path = dir.join("master.wav");
    write_file_atomic(&master_path, &encode_wav_i16(&take_samples, rate)).expect("write master");

    let ext_abs = ext_wav_path.to_string_lossy().replace('\\', "/");
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="1" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="40"/>
    <Tracks>
      <AudioTrack Id="1">
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <AudioClip Id="1" Time="0">
              <CurrentStart Value="0"/><CurrentEnd Value="20"/>
              <SampleRef><FileRef>
                <RelativePath Value="../SecretExternalLibrary/SunoHiddenStemSample.wav"/>
                <Path Value="{ext_abs}"/>
              </FileRef><DefaultDuration Value="441000"/><DefaultSampleRate Value="44100"/></SampleRef>
            </AudioClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
        </DeviceChain>
      </AudioTrack>
    </Tracks>
    <MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume><Tempo><Manual Value="120.0"/></Tempo></Mixer></DeviceChain></MainTrack>
  </LiveSet>
</Ableton>"#
    );
    write_file_atomic(&project_dir.join("Session.als"), &gzip_compress(&xml)).expect("write als");

    let pf = preflight_ableton_project(&project_dir, None, Some(&master_path)).expect("preflight");
    assert_eq!(pf.external_sample_refs_total, 1);
    assert_eq!(pf.external_sample_refs_resolvable, 1);
    assert_eq!(
        pf.recommendation,
        PreflightRecommendation::ResolveExternalAuto
    );

    let root = public_workspace_root();
    let req = AuditProjectRequest {
        project_dir,
        als_file: None,
        master_audio: master_path,
        registry_path: root.join("data").join("plugins_registry.bin"),
        expected_authority_pubkey: Some(pinned_authority_pubkey().expect("pinned pk")),
        audit_timestamp_utc: 1_764_000_000,
        resolve_external_samples: true,
        stems_dir: None,
        tap_file: None,
    };
    let out = audit_ableton_project(&req).expect("audit with resolved ext");
    assert!(
        out.digest
            .structural_indicators
            .preexisting_c2pa_generative_detected,
        "resolved external sample >8s carrying AI C2PA manifest must be flagged"
    );
    assert!(
        out.digest.r_global_correlation > 0.90,
        "resolved external sample must drive real alignment, got {}",
        out.digest.r_global_correlation
    );
    let digest_str = String::from_utf8_lossy(&out.canonical_json_bytes).to_ascii_lowercase();
    assert!(!digest_str.contains("sunohiddenstemsample"));
    assert!(!digest_str.contains("secretexternallibrary"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_preflight_recommends_freeze_when_35pct_plus_active_tracks_are_unfrozen_synths() {
    let dir =
        std::env::temp_dir().join(format!("veridaw_preflight_unfrozen_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    let mut tracks_xml = String::new();
    for id in 1..=7 {
        let _ = write!(
            tracks_xml,
            r#"
      <MidiTrack Id="{id}">
        <Name><EffectiveName Value="Synth {id}"/></Name>
        <Freeze Value="false"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <MidiClip Id="10{id}" Time="0"><CurrentStart Value="0"/><CurrentEnd Value="16"/>
              <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes><MidiNoteEvent Time="0" Duration="1" Velocity="96"/></Notes></KeyTrack></KeyTracks></Notes>
            </MidiClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <DeviceChain><Devices><Drift Id="20{id}"><On><Manual Value="true"/></On></Drift></Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>"#
        );
    }
    let sample_dir = dir.join("Samples").join("Recorded");
    fs::create_dir_all(&sample_dir).expect("mkdir samples");
    let dummy_wav = encode_wav_i16(&build_aperiodic_multiband_samples(1.0, 44_100), 44_100);
    write_file_atomic(&sample_dir.join("audio_stem.wav"), &dummy_wav).expect("write dummy wav");

    for id in 8..=13 {
        let _ = write!(
            tracks_xml,
            r#"
      <AudioTrack Id="{id}">
        <Name><EffectiveName Value="Audio {id}"/></Name>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <AudioClip Id="30{id}" Time="0">
              <CurrentStart Value="0"/><CurrentEnd Value="16"/>
              <SampleRef><FileRef><RelativePath Value="Samples/Recorded/audio_stem.wav"/></FileRef>
                <DefaultDuration Value="44100"/><DefaultSampleRate Value="44100"/>
              </SampleRef>
            </AudioClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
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
    <MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume><Tempo><Manual Value="120.0"/></Tempo></Mixer></DeviceChain></MainTrack>
  </LiveSet>
</Ableton>"#
    );
    write_file_atomic(&dir.join("Session.als"), &gzip_compress(&xml)).expect("write als");

    let pf = preflight_ableton_project(&dir, None, None).expect("preflight");
    assert_eq!(pf.active_midi_tracks, 7);
    assert_eq!(pf.active_audio_tracks, 6);
    assert_eq!(pf.unfrozen_midi_tracks_estimate, 7);
    assert_eq!(
        pf.recommendation,
        PreflightRecommendation::ReadyStructuralDaw,
        "7/13 unfrozen synth tracks must report READY_STRUCTURAL_DAW instead of READY_DIRECT or blocking freeze"
    );

    let _ = fs::remove_dir_all(&dir);
}
