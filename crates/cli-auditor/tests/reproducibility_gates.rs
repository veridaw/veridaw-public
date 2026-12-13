#![forbid(unsafe_code)]

//! Scientific reproducibility, CLI-vs-WASM parity (> 64 backups), and re-export stability gates.

use std::f64::consts::PI;
use std::fmt::Write as _;
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use cli_auditor::{AuditProjectRequest, audit_ableton_project, pinned_authority_pubkey};
use flate2::Compression;
use flate2::write::GzEncoder;
use forensic_types::ForensicDigest;
use hound::{SampleFormat, WavSpec, WavWriter};
use wasm_verifier::BrowserProjectSession;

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

fn encode_wav_i16_stereo(samples: &[(i16, i16)], sample_rate_hz: u32) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    let spec = WavSpec {
        channels: 2,
        sample_rate: sample_rate_hz,
        bits_per_sample: 16,
        sample_format: SampleFormat::Int,
    };
    {
        let mut w = WavWriter::new(&mut cursor, spec).expect("wav writer");
        for &(l, r) in samples {
            w.write_sample(l).expect("write L");
            w.write_sample(r).expect("write R");
        }
        w.finalize().expect("finalize wav");
    }
    cursor.into_inner()
}

fn build_aperiodic_multiband_stereo(duration_sec: f64, rate: u32) -> Vec<(i16, i16)> {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let total = (duration_sec * f64::from(rate)).round() as usize;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let num_blocks = ((duration_sec * 2.0).ceil() as usize).max(1);
    let mut rng = 0x1122_3344_5566_7788_u64;
    let mut gates = Vec::with_capacity(num_blocks);
    for _ in 0..num_blocks {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let low = if rng % 3 == 0 { 1.0 } else { 0.08 };
        let mid = if (rng >> 8) % 2 == 0 { 1.0 } else { 0.08 };
        let high = if (rng >> 16) % 5 < 2 { 1.0 } else { 0.08 };
        gates.push((low, mid, high));
    }

    let mut tex_rng = 0xCAFE_BABE_1234_5678_u64;
    let mut lp_l = 0.0_f64;
    let mut lp_r = 0.0_f64;
    let mut out = Vec::with_capacity(total);
    for i in 0..total {
        #[allow(clippy::cast_precision_loss)]
        let t = (i as f64) / f64::from(rate);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let b = ((t * 2.0).floor() as usize).min(num_blocks - 1);
        let (gl, gm, gh) = gates[b];
        tex_rng ^= tex_rng << 13;
        tex_rng ^= tex_rng >> 7;
        tex_rng ^= tex_rng << 17;
        #[allow(clippy::cast_precision_loss)]
        let white_l = ((tex_rng & 0xFFFF) as f64 / 32768.0) - 1.0;
        #[allow(clippy::cast_precision_loss)]
        let white_r = (((tex_rng >> 16) & 0xFFFF) as f64 / 32768.0) - 1.0;
        lp_l = 0.85 * lp_l + 0.15 * white_l;
        lp_r = 0.85 * lp_r + 0.15 * white_r;
        let val_l = gl * (2.0 * PI * 75.0 * t).sin()
            + gm * (0.15 * lp_l + {
                let mut sum = 0.0_f64;
                for h in 0_u32..33 {
                    let freq = 308.0 * 1.0785_f64.powi(i32::try_from(h).unwrap_or(0));
                    let mod_w = if ((rng >> (h % 24)) ^ u64::try_from(b).unwrap_or(0)) & 1 == 0 {
                        1.0
                    } else {
                        0.25
                    };
                    sum += mod_w * (2.0 * PI * freq * t + f64::from(h) * 0.37).sin();
                }
                sum * 0.08
            })
            + gh * (2.0 * PI * 7500.0 * t).sin();
        let val_r = gl * (2.0 * PI * 75.0 * t + 0.12).sin()
            + gm * (0.15 * lp_r + {
                let mut sum = 0.0_f64;
                for h in 0_u32..33 {
                    let freq = 308.0 * 1.0785_f64.powi(i32::try_from(h).unwrap_or(0));
                    let mod_w = if ((rng >> (h % 24)) ^ u64::try_from(b).unwrap_or(0)) & 1 == 0 {
                        1.0
                    } else {
                        0.25
                    };
                    sum += mod_w * (2.0 * PI * freq * t + f64::from(h) * 0.51).sin();
                }
                sum * 0.08
            })
            + gh * (2.0 * PI * 7500.0 * t + 0.18).sin();
        #[allow(clippy::cast_possible_truncation)]
        let l = (val_l * 6000.0).round() as i16;
        #[allow(clippy::cast_possible_truncation)]
        let r = (val_r * 6000.0).round() as i16;
        out.push((l, r));
    }
    out
}

fn build_synthetic_live12_xml(note_count: usize, extra_pointee_base: u64) -> String {
    let mut notes = String::new();
    for i in 0..note_count {
        let vel = 70 + (i % 45);
        let _ = write!(
            notes,
            r#"<MidiNoteEvent Time="{i}.0" Duration="0.5" Velocity="{vel}" OffVelocity="60" VelocityDeviation="1.5" IsEnabled="true"/>"#
        );
    }

    let p_drift = extra_pointee_base;
    let p_auto = extra_pointee_base + 1;
    let p_tempo = extra_pointee_base + 2;
    let next_id = extra_pointee_base + 50;

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="7" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="{next_id}"/>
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
            <Drift><On><Manual Value="true"/></On><Pointee Id="{p_drift}"/></Drift>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <AudioTrack Id="2">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="1.0"/><AutomationTarget Id="{p_auto}"/></Volume>
          </Mixer>
          <AutomationEnvelopes><Envelopes><AutomationEnvelope Id="1">
            <EnvelopeTarget><PointeeId Value="{p_auto}"/></EnvelopeTarget>
            <Automation><Events>
              <FloatEvent Time="0" Value="1.0"/>
              <FloatEvent Time="24" Value="0.95"/>
              <FloatEvent Time="48" Value="1.0"/>
            </Events></Automation>
          </AutomationEnvelope></Envelopes></AutomationEnvelopes>
          <MainSequencer>
            <ClipTimeable><ArrangerAutomation><Events>
              <AudioClip Id="30" Time="0">
                <CurrentStart Value="0"/><CurrentEnd Value="48"/>
                <SampleRef><FileRef><RelativePath Value="Samples/Processed/Freeze/track2_freeze.wav"/></FileRef>
                  <DefaultDuration Value="1152000"/><DefaultSampleRate Value="48000"/>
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
        <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume><Tempo><Manual Value="120.0"/><AutomationTarget Id="{p_tempo}"/></Tempo></Mixer>
      </DeviceChain>
    </MainTrack>
  </LiveSet>
</Ableton>"#
    )
}

fn create_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "veridaw_repro_{label}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct SyntheticProject {
    main_als: Vec<u8>,
    main_mtime_sec: u64,
    backups: Vec<(String, Vec<u8>)>,
    freeze_wav: Vec<u8>,
    master_wav: Vec<u8>,
    master_path: PathBuf,
}

fn create_synthetic_project(
    root: &Path,
    backup_count: usize,
    sample_rate: u32,
    duration_sec: f64,
) -> SyntheticProject {
    let samples_dir = root.join("Samples").join("Processed").join("Freeze");
    let backup_dir = root.join("Backup");
    fs::create_dir_all(&samples_dir).expect("create samples dir");
    fs::create_dir_all(&backup_dir).expect("create backup dir");

    let master_samples = build_aperiodic_multiband_stereo(duration_sec, sample_rate);
    let master_wav = encode_wav_i16_stereo(&master_samples, sample_rate);
    let freeze_wav = encode_wav_i16_stereo(&master_samples, sample_rate);

    let freeze_path = samples_dir.join("track2_freeze.wav");
    fs::write(&freeze_path, &freeze_wav).expect("write freeze wav");
    let master_path = root.join("master.wav");
    fs::write(&master_path, &master_wav).expect("write master wav");

    let mut backups = Vec::with_capacity(backup_count);
    for i in 0..backup_count {
        let day = 1 + (i % 28);
        let hour = (i / 28) % 24;
        let min = i % 60;
        let sec = (i * 7) % 60;
        let fname = format!("Session [2026-12-{day:02} {hour:02}{min:02}{sec:02}].als");
        let rel = format!("Backup/{fname}");
        let note_cnt = 10 + (i % 38);
        let gz = gzip_compress(&build_synthetic_live12_xml(note_cnt, 100));
        fs::write(backup_dir.join(&fname), &gz).expect("write backup");
        backups.push((rel, gz));
    }

    let main_als = gzip_compress(&build_synthetic_live12_xml(48, 100));
    let main_als_path = root.join("Session.als");
    fs::write(&main_als_path, &main_als).expect("write main als");
    let main_mtime_sec = fs::metadata(&main_als_path)
        .expect("main als metadata")
        .modified()
        .expect("main als mtime")
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    SyntheticProject {
        main_als,
        main_mtime_sec,
        backups,
        freeze_wav,
        master_wav,
        master_path,
    }
}

#[test]
fn repeatability_five_runs_different_timestamps_zero_drift() {
    let root = create_temp_dir("five_runs");
    let proj = create_synthetic_project(&root, 5, 48_000, 24.0);
    let registry_path = public_workspace_root()
        .join("data")
        .join("plugins_registry.bin");

    let mut digests = Vec::with_capacity(5);
    let mut repro_hashes = Vec::with_capacity(5);
    for idx in 0..5_i64 {
        let out = audit_ableton_project(&AuditProjectRequest {
            project_dir: root.clone(),
            als_file: None,
            master_audio: proj.master_path.clone(),
            registry_path: registry_path.clone(),
            expected_authority_pubkey: Some(pinned_authority_pubkey().expect("pinned pk")),
            audit_timestamp_utc: 1_796_700_000 + idx * 1_337,
            resolve_external_samples: false,
            stems_dir: None,
            tap_file: None,
        })
        .expect("audit run");
        let repro = out
            .digest
            .reproducible_core_blake3()
            .expect("repro core hash");
        digests.push(out.digest);
        repro_hashes.push(repro);
    }

    let ref_d = &digests[0];
    let ref_r = &repro_hashes[0];
    for i in 1..5 {
        let d = &digests[i];
        assert_eq!(repro_hashes[i], *ref_r, "reproducible_core_blake3 drifted");
        assert_eq!(d.pcm_audio_blake3, ref_d.pcm_audio_blake3);
        assert_eq!(d.als_project_tree_blake3, ref_d.als_project_tree_blake3);
        assert_eq!(
            d.r_global_correlation.to_bits(),
            ref_d.r_global_correlation.to_bits()
        );
        assert_eq!(d.band_correlations, ref_d.band_correlations);
        assert_eq!(d.structural_indicators, ref_d.structural_indicators);
        assert_eq!(d.master_spectral_telemetry, ref_d.master_spectral_telemetry);
        assert_eq!(d.long_sample_telemetries, ref_d.long_sample_telemetries);
        assert_eq!(d.perceptual_fingerprint, ref_d.perceptual_fingerprint);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_and_wasm_browser_session_exact_parity_over_64_backups() {
    let root = create_temp_dir("cli_wasm_70_backups");
    let proj = create_synthetic_project(&root, 70, 48_000, 24.0);
    let registry_path = public_workspace_root()
        .join("data")
        .join("plugins_registry.bin");
    let registry_bytes = fs::read(&registry_path).expect("read registry bin");

    let cli_out = audit_ableton_project(&AuditProjectRequest {
        project_dir: root.clone(),
        als_file: None,
        master_audio: proj.master_path,
        registry_path,
        expected_authority_pubkey: Some(pinned_authority_pubkey().expect("pinned pk")),
        audit_timestamp_utc: 1_796_800_000,
        resolve_external_samples: false,
        stems_dir: None,
        tap_file: None,
    })
    .expect("cli audit");

    let mut session = BrowserProjectSession::new();
    #[allow(clippy::cast_precision_loss)]
    let pf_raw = session.set_main_als(&proj.main_als, Some(proj.main_mtime_sec as f64));
    let pf_val: serde_json::Value = serde_json::from_str(&pf_raw).expect("parse preflight");
    assert_eq!(pf_val["ok"], serde_json::Value::Bool(true));

    for (rel, bytes) in &proj.backups {
        let rep_raw = session.add_backup_als(rel, bytes, Some(1_796_700_000.0));
        let rep_val: serde_json::Value = serde_json::from_str(&rep_raw).expect("parse backup rep");
        assert_eq!(rep_val["ok"], serde_json::Value::Bool(true));
    }

    let samp_raw = session.add_sample_file(
        "Samples/Processed/Freeze/track2_freeze.wav",
        &proj.freeze_wav,
    );
    let samp_val: serde_json::Value = serde_json::from_str(&samp_raw).expect("parse sample rep");
    assert_eq!(samp_val["ok"], serde_json::Value::Bool(true));

    let audit_raw =
        session.finalize_audit_json(&proj.master_wav, &registry_bytes, Some(1_796_800_123.0));
    let audit_val: serde_json::Value = serde_json::from_str(&audit_raw).expect("parse wasm audit");
    assert_eq!(audit_val["ok"], serde_json::Value::Bool(true));

    let wasm_digest: ForensicDigest =
        serde_json::from_value(audit_val["digest"].clone()).expect("deserialize wasm digest");
    let wasm_summary_repro = audit_val["summary"]["reproducible_core_blake3"]
        .as_str()
        .expect("repro summary hash");

    assert_eq!(
        cli_out.digest.structural_indicators.backup_snapshot_count,
        70
    );
    assert_eq!(wasm_digest.structural_indicators.backup_snapshot_count, 70);
    assert_eq!(
        cli_out.digest.als_project_tree_blake3,
        wasm_digest.als_project_tree_blake3
    );
    assert_eq!(
        cli_out.digest.pcm_audio_blake3,
        wasm_digest.pcm_audio_blake3
    );
    assert!((cli_out.digest.r_global_correlation - wasm_digest.r_global_correlation).abs() < 1e-12);
    assert!(
        (cli_out.digest.band_correlations.band1_low_20_150hz
            - wasm_digest.band_correlations.band1_low_20_150hz)
            .abs()
            < 1e-12
    );
    assert!(
        (cli_out.digest.band_correlations.band2_mid_150_4000hz
            - wasm_digest.band_correlations.band2_mid_150_4000hz)
            .abs()
            < 1e-12
    );
    assert!(
        (cli_out.digest.band_correlations.band3_high_4000_16000hz
            - wasm_digest.band_correlations.band3_high_4000_16000hz)
            .abs()
            < 1e-12
    );
    assert_eq!(
        cli_out.digest.band_correlations.optimal_lag_seconds,
        wasm_digest.band_correlations.optimal_lag_seconds
    );
    let cli_ind = &cli_out.digest.structural_indicators;
    let wasm_ind = &wasm_digest.structural_indicators;
    assert_eq!(cli_ind.topology_valid, wasm_ind.topology_valid);
    assert_eq!(
        cli_ind.backup_snapshot_count,
        wasm_ind.backup_snapshot_count
    );
    assert_eq!(
        cli_ind.backup_distinct_timestamps_count,
        wasm_ind.backup_distinct_timestamps_count
    );
    assert_eq!(
        cli_ind.backup_non_monotonic_steps,
        wasm_ind.backup_non_monotonic_steps
    );
    assert_eq!(cli_ind.backup_span_seconds, wasm_ind.backup_span_seconds);
    assert_eq!(cli_ind.active_midi_tracks, wasm_ind.active_midi_tracks);
    assert_eq!(cli_ind.active_audio_tracks, wasm_ind.active_audio_tracks);
    assert_eq!(
        cli_ind.midi_biometrics.total_enabled_notes,
        wasm_ind.midi_biometrics.total_enabled_notes
    );
    assert!(
        (cli_ind.midi_biometrics.velocity_std_dev - wasm_ind.midi_biometrics.velocity_std_dev)
            .abs()
            < 1e-12
    );
    assert!(
        (cli_ind.midi_biometrics.grid_snapped_note_ratio
            - wasm_ind.midi_biometrics.grid_snapped_note_ratio)
            .abs()
            < 1e-12
    );
    assert_eq!(
        cli_ind.backup_max_single_step_note_surge_ratio,
        wasm_ind.backup_max_single_step_note_surge_ratio
    );
    assert_eq!(
        cli_ind.backup_min_pointee_continuity,
        wasm_ind.backup_min_pointee_continuity
    );
    assert_eq!(
        cli_out.digest.long_sample_telemetries,
        wasm_digest.long_sample_telemetries
    );

    let cli_repro = cli_out
        .digest
        .reproducible_core_blake3()
        .expect("cli repro hash");
    let wasm_repro = wasm_digest
        .reproducible_core_blake3()
        .expect("wasm repro hash");
    assert_eq!(cli_repro, wasm_repro);
    assert_eq!(wasm_summary_repro, wasm_repro.as_str());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn daw_reexport_dither_and_gain_perturbation_stability() {
    let root = create_temp_dir("dither_gain");
    let proj = create_synthetic_project(&root, 4, 48_000, 24.0);
    let master_path_a = proj.master_path;
    let registry_path = public_workspace_root()
        .join("data")
        .join("plugins_registry.bin");

    // Simulate a second Ableton export of the exact same project with +0.1 dB gain and deterministic TPDF dither.
    let base_samples = build_aperiodic_multiband_stereo(24.0, 48_000);
    let gain_01db = 10.0_f64.powf(0.1 / 20.0);
    let mut prng = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next_u01 = || -> f64 {
        prng ^= prng << 13;
        prng ^= prng >> 7;
        prng ^= prng << 17;
        #[allow(clippy::cast_precision_loss)]
        let u = (prng >> 11) as f64 / ((1_u64 << 53) as f64);
        u
    };

    let perturbed: Vec<(i16, i16)> = base_samples
        .iter()
        .map(|&(l, r)| {
            // Realistic 16-bit Ableton TPDF dither (+/- 1.0 LSB) + +0.1 dB gain shift.
            let tpdf_l = next_u01() - next_u01();
            let tpdf_r = next_u01() - next_u01();
            #[allow(clippy::cast_possible_truncation)]
            let nl = (f64::from(l) * gain_01db + tpdf_l)
                .round()
                .clamp(-32768.0, 32767.0) as i16;
            #[allow(clippy::cast_possible_truncation)]
            let nr = (f64::from(r) * gain_01db + tpdf_r)
                .round()
                .clamp(-32768.0, 32767.0) as i16;
            (nl, nr)
        })
        .collect();
    let master_path_b = root.join("master_dithered.wav");
    fs::write(&master_path_b, encode_wav_i16_stereo(&perturbed, 48_000)).expect("write master b");

    let out_a = audit_ableton_project(&AuditProjectRequest {
        project_dir: root.clone(),
        als_file: None,
        master_audio: master_path_a,
        registry_path: registry_path.clone(),
        expected_authority_pubkey: Some(pinned_authority_pubkey().expect("pinned pk")),
        audit_timestamp_utc: 1_796_800_000,
        resolve_external_samples: false,
        stems_dir: None,
        tap_file: None,
    })
    .expect("audit A");

    let out_b = audit_ableton_project(&AuditProjectRequest {
        project_dir: root.clone(),
        als_file: None,
        master_audio: master_path_b,
        registry_path,
        expected_authority_pubkey: Some(pinned_authority_pubkey().expect("pinned pk")),
        audit_timestamp_utc: 1_796_800_000,
        resolve_external_samples: false,
        stems_dir: None,
        tap_file: None,
    })
    .expect("audit B");

    assert_ne!(out_a.digest.pcm_audio_blake3, out_b.digest.pcm_audio_blake3);
    assert!(
        (out_a.digest.r_global_correlation - out_b.digest.r_global_correlation).abs() <= 0.005,
        "r_global drifted beyond 0.005: {} vs {}",
        out_a.digest.r_global_correlation,
        out_b.digest.r_global_correlation
    );
    assert!(
        (out_a.digest.band_correlations.band1_low_20_150hz
            - out_b.digest.band_correlations.band1_low_20_150hz)
            .abs()
            <= 0.01
    );
    assert!(
        (out_a.digest.band_correlations.band2_mid_150_4000hz
            - out_b.digest.band_correlations.band2_mid_150_4000hz)
            .abs()
            <= 0.01
    );
    assert!(
        (out_a.digest.band_correlations.band3_high_4000_16000hz
            - out_b.digest.band_correlations.band3_high_4000_16000hz)
            .abs()
            <= 0.01
    );

    let fp_a = out_a.digest.perceptual_fingerprint.as_ref().expect("fp A");
    let fp_b = out_b.digest.perceptual_fingerprint.as_ref().expect("fp B");
    let sim = dsp_extractor::compare_perceptual_fingerprints(fp_a, fp_b).expect("fp sim");
    assert!(
        sim >= 0.90,
        "perceptual fingerprint similarity dropped: {sim}"
    );

    assert!(
        out_b
            .digest
            .master_spectral_telemetry
            .max_drop_db_500hz_around_16k
            < 28.0
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_and_wasm_parity_on_aux_class_b_comp_and_backup_class_c() {
    let root = create_temp_dir("aux_comp_backup_c");
    let proj = create_synthetic_project(&root, 2, 48_000, 12.0);

    // Inject Scaler 2 (vst2:53636c32 -> ClassBComp) on Track 1 in main .als, and
    // an autonomous AI plugin (vst2:4149474e -> ClassC) in an extra Backup/ snapshot deleted from main.
    let mut main_xml = build_synthetic_live12_xml(48, 100);
    main_xml = main_xml.replace(
        r#"<Drift><On><Manual Value="true"/></On><Pointee Id="100"/></Drift>"#,
        r#"<Drift><On><Manual Value="true"/></On><Pointee Id="100"/></Drift><PluginDevice><On><Manual Value="true"/></On><PluginDesc><VstPluginInfo><UniqueId Value="1399024690"/></VstPluginInfo></PluginDesc></PluginDevice>"#,
    );
    let main_als = gzip_compress(&main_xml);
    let main_als_path = root.join("Session.als");
    fs::write(&main_als_path, &main_als).expect("overwrite Session.als");
    #[allow(clippy::cast_precision_loss)]
    let main_mtime_sec = fs::metadata(&main_als_path)
        .expect("meta")
        .modified()
        .expect("modified")
        .duration_since(std::time::UNIX_EPOCH)
        .expect("epoch")
        .as_secs() as f64;

    let mut backup_c_xml = build_synthetic_live12_xml(24, 100);
    backup_c_xml = backup_c_xml.replace(
        r#"<Drift><On><Manual Value="true"/></On><Pointee Id="100"/></Drift>"#,
        r#"<Drift><On><Manual Value="true"/></On><Pointee Id="100"/></Drift><PluginDevice><On><Manual Value="true"/></On><PluginDesc><VstPluginInfo><UniqueId Value="1095321422"/></VstPluginInfo></PluginDesc></PluginDevice>"#,
    );
    let backup_c_rel = "Backup/Session [2026-12-03 120000].als".to_owned();
    let backup_c_bytes = gzip_compress(&backup_c_xml);
    fs::write(root.join(&backup_c_rel), &backup_c_bytes).expect("write backup c");

    let registry_path = public_workspace_root()
        .join("data")
        .join("plugins_registry.bin");
    let registry_bytes = fs::read(&registry_path).expect("read registry bin");

    let cli_out = audit_ableton_project(&AuditProjectRequest {
        project_dir: root.clone(),
        als_file: None,
        master_audio: proj.master_path,
        registry_path,
        expected_authority_pubkey: Some(pinned_authority_pubkey().expect("pinned pk")),
        audit_timestamp_utc: 1_796_800_000,
        resolve_external_samples: false,
        stems_dir: None,
        tap_file: None,
    })
    .expect("cli audit");

    let mut session = BrowserProjectSession::new();
    let _ = session.set_main_als(&main_als, Some(main_mtime_sec));
    for (rel, bytes) in &proj.backups {
        let _ = session.add_backup_als(rel, bytes, Some(1_796_700_000.0));
    }
    let _ = session.add_backup_als(&backup_c_rel, &backup_c_bytes, Some(1_796_750_000.0));
    let _ = session.add_sample_file(
        "Samples/Processed/Freeze/track2_freeze.wav",
        &proj.freeze_wav,
    );
    let audit_raw =
        session.finalize_audit_json(&proj.master_wav, &registry_bytes, Some(1_796_800_123.0));
    let audit_val: serde_json::Value = serde_json::from_str(&audit_raw).expect("parse wasm");
    assert_eq!(audit_val["ok"], serde_json::Value::Bool(true));

    let wasm_digest: ForensicDigest =
        serde_json::from_value(audit_val["digest"].clone()).expect("wasm digest");

    assert_eq!(cli_out.digest.plugin_classification.class_b_comp_count, 1);
    assert_eq!(
        cli_out
            .digest
            .plugin_classification
            .historical_class_c_count,
        1
    );
    assert_eq!(
        cli_out
            .digest
            .plugin_classification
            .class_b_comp_track_ratio_bp,
        10_000
    );
    assert_eq!(
        cli_out
            .digest
            .reproducible_core_blake3()
            .expect("cli repro"),
        wasm_digest.reproducible_core_blake3().expect("wasm repro")
    );
    assert_eq!(
        audit_val["summary"]["predicted_craft_designation"],
        serde_json::Value::from("AUTONOMOUS_AI_REJECTED")
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_and_wasm_parity_with_exported_stems_dir_and_log_rms() {
    let root = create_temp_dir("stems_dir_parity");
    let stems_dir = root.join("stems_for_veridaw");
    let backup_dir = root.join("Backup");
    fs::create_dir_all(&stems_dir).expect("mkdir stems");
    fs::create_dir_all(&backup_dir).expect("mkdir backup");

    let rate = 44_100_u32;
    let dur = 10.0_f64;
    let stem1_pcm = build_aperiodic_multiband_stereo(dur, rate);
    let stem2_pcm: Vec<(i16, i16)> = stem1_pcm
        .iter()
        .enumerate()
        .map(|(i, &(l, r))| {
            let atten = if (i / 4410) % 2 == 0 { 0.4 } else { 0.8 };
            #[allow(clippy::cast_possible_truncation)]
            (
                (f64::from(l) * atten * 0.5) as i16,
                (f64::from(r) * atten * 0.5) as i16,
            )
        })
        .collect();
    let master_pcm: Vec<(i16, i16)> = stem1_pcm
        .iter()
        .zip(stem2_pcm.iter())
        .map(|(&(l1, r1), &(l2, r2))| {
            #[allow(clippy::cast_possible_truncation)]
            let nl = (f64::from(l1) + f64::from(l2)).clamp(-32_000.0, 32_000.0) as i16;
            #[allow(clippy::cast_possible_truncation)]
            let nr = (f64::from(r1) + f64::from(r2)).clamp(-32_000.0, 32_000.0) as i16;
            (nl, nr)
        })
        .collect();

    let s1_wav = encode_wav_i16_stereo(&stem1_pcm, rate);
    let s2_wav = encode_wav_i16_stereo(&stem2_pcm, rate);
    let m_wav = encode_wav_i16_stereo(&master_pcm, rate);
    fs::write(stems_dir.join("01_kick.wav"), &s1_wav).expect("write s1");
    fs::write(stems_dir.join("02_bass.wav"), &s2_wav).expect("write s2");
    let master_path = root.join("master.wav");
    fs::write(&master_path, &m_wav).expect("write m");

    let main_xml = build_synthetic_live12_xml(32, 200);
    let main_als = gzip_compress(&main_xml);
    let main_als_path = root.join("Session.als");
    fs::write(&main_als_path, &main_als).expect("write als");
    #[allow(clippy::cast_precision_loss)]
    let main_mtime_sec = fs::metadata(&main_als_path)
        .expect("meta")
        .modified()
        .expect("modified")
        .duration_since(std::time::UNIX_EPOCH)
        .expect("epoch")
        .as_secs() as f64;
    let b1 = gzip_compress(&build_synthetic_live12_xml(16, 150));
    fs::write(backup_dir.join("Session [2026-12-10 100000].als"), &b1).expect("write b1");

    let registry_path = public_workspace_root()
        .join("data")
        .join("plugins_registry.bin");
    let registry_bytes = fs::read(&registry_path).expect("read reg");

    let cli_out = audit_ableton_project(&AuditProjectRequest {
        project_dir: root.clone(),
        als_file: None,
        master_audio: master_path,
        registry_path,
        expected_authority_pubkey: Some(pinned_authority_pubkey().expect("pinned pk")),
        audit_timestamp_utc: 1_796_800_000,
        resolve_external_samples: false,
        stems_dir: Some(stems_dir),
        tap_file: None,
    })
    .expect("cli stems audit");

    let mut session = BrowserProjectSession::new();
    let _ = session.set_main_als(&main_als, Some(main_mtime_sec));
    let _ = session.add_backup_als(
        "Backup/Session [2026-12-10 100000].als",
        &b1,
        Some(1_796_790_000.0),
    );
    let _ = session.add_stem_file("stems_for_veridaw/01_kick.wav", &s1_wav);
    let _ = session.add_stem_file("stems_for_veridaw/02_bass.wav", &s2_wav);
    let wasm_raw = session.finalize_audit_json(&m_wav, &registry_bytes, Some(1_796_800_555.0));
    let wasm_val: serde_json::Value = serde_json::from_str(&wasm_raw).expect("parse wasm");
    assert_eq!(wasm_val["ok"], serde_json::Value::Bool(true));

    let wasm_digest: ForensicDigest =
        serde_json::from_value(wasm_val["digest"].clone()).expect("wasm digest");
    assert_eq!(cli_out.digest.structural_indicators.exported_stems_count, 2);
    assert_eq!(wasm_digest.structural_indicators.exported_stems_count, 2);
    assert!(cli_out.digest.r_global_correlation >= 0.90);
    assert!(cli_out.digest.log_rms_r_global.is_some());
    assert_eq!(
        cli_out
            .digest
            .reproducible_core_blake3()
            .expect("cli repro"),
        wasm_digest.reproducible_core_blake3().expect("wasm repro")
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_and_wasm_parity_with_tap_witness_file() {
    let root = create_temp_dir("tap_witness_parity");
    let backup_dir = root.join("Backup");
    fs::create_dir_all(&backup_dir).expect("mkdir backup");

    let rate = 48_000_u32;
    let dur = 16.0_f64;
    let stereo = build_aperiodic_multiband_stereo(dur, rate);
    let m_wav = encode_wav_i16_stereo(&stereo, rate);
    let master_path = root.join("master.wav");
    fs::write(&master_path, &m_wav).expect("write master");

    let mut rec =
        veridaw_tap_dsp::TapStreamRecorder::new(rate, "Ableton Live", "VST3", "offline_bounce");
    for chunk in stereo.chunks(512) {
        let l: Vec<f32> = chunk
            .iter()
            .map(|&(a, _)| f32::from(a) / 32_768.0)
            .collect();
        let r: Vec<f32> = chunk
            .iter()
            .map(|&(_, b)| f32::from(b) / 32_768.0)
            .collect();
        rec.push_stereo_block(&l, &r, 120.0, 0.0);
    }
    let witness = rec
        .finalize_witness(&"aa".repeat(32))
        .expect("finalize tap");
    let tap_path = root.join("session.vdawtap");
    veridaw_tap_dsp::write_witness_atomic(&tap_path, &witness).expect("write tap");
    let tap_raw = fs::read_to_string(&tap_path).expect("read tap");

    let main_xml = build_synthetic_live12_xml(32, 200);
    let main_als = gzip_compress(&main_xml);
    let main_als_path = root.join("Session.als");
    fs::write(&main_als_path, &main_als).expect("write als");
    #[allow(clippy::cast_precision_loss)]
    let main_mtime_sec = fs::metadata(&main_als_path)
        .expect("meta")
        .modified()
        .expect("modified")
        .duration_since(std::time::UNIX_EPOCH)
        .expect("epoch")
        .as_secs() as f64;
    let b1 = gzip_compress(&build_synthetic_live12_xml(16, 150));
    fs::write(backup_dir.join("Session [2026-12-10 100000].als"), &b1).expect("write b1");

    let pf = cli_auditor::pipeline::preflight_ableton_project_with_inputs(
        &root,
        None,
        Some(&master_path),
        None,
        None,
    )
    .expect("preflight tap");
    assert!(pf.tap_witness_detected);
    assert_eq!(
        pf.recommendation,
        cli_auditor::pipeline::PreflightRecommendation::ReadyTapGold
    );

    let registry_path = public_workspace_root()
        .join("data")
        .join("plugins_registry.bin");
    let registry_bytes = fs::read(&registry_path).expect("read reg");

    let cli_out = audit_ableton_project(&AuditProjectRequest {
        project_dir: root.clone(),
        als_file: None,
        master_audio: master_path,
        registry_path,
        expected_authority_pubkey: Some(pinned_authority_pubkey().expect("pinned pk")),
        audit_timestamp_utc: 1_796_800_000,
        resolve_external_samples: false,
        stems_dir: None,
        tap_file: None,
    })
    .expect("cli tap audit");

    let mut session = BrowserProjectSession::new();
    let _ = session.set_main_als(&main_als, Some(main_mtime_sec));
    let _ = session.add_backup_als(
        "Backup/Session [2026-12-10 100000].als",
        &b1,
        Some(1_796_790_000.0),
    );
    let tap_ack: serde_json::Value =
        serde_json::from_str(&session.set_tap_witness_json(&tap_raw)).expect("parse tap ack");
    assert_eq!(tap_ack["ok"], serde_json::Value::Bool(true));

    let wasm_raw = session.finalize_audit_json(&m_wav, &registry_bytes, Some(1_796_800_555.0));
    let wasm_val: serde_json::Value = serde_json::from_str(&wasm_raw).expect("parse wasm");
    assert_eq!(wasm_val["ok"], serde_json::Value::Bool(true));
    assert_eq!(
        wasm_val["summary"]["predicted_profile"],
        serde_json::Value::from("master_tap_witness")
    );
    let wasm_digest: ForensicDigest =
        serde_json::from_value(wasm_val["digest"].clone()).expect("wasm digest");

    assert!(cli_out.digest.structural_indicators.tap_witness_present);
    assert!(cli_out.digest.tap_r_global.is_some_and(|r| r >= 0.92));
    assert_eq!(
        cli_out
            .digest
            .reproducible_core_blake3()
            .expect("cli tap repro"),
        wasm_digest
            .reproducible_core_blake3()
            .expect("wasm tap repro")
    );

    let _ = fs::remove_dir_all(&root);
}
