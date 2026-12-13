use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use adapter_ableton::backup_diff::BackupFileInput;
use adapter_ableton::{
    ExternalSampleRef, FsProjectSource, LocalParsedProject, LocalSampleAsset, ProjectSource,
    parse_project_local,
};
use dsp_extractor::{
    ArrangementAudioClip, AudioContainerHint, LONG_SAMPLE_THRESHOLD_SECONDS,
    analyze_stem_split_forensics, compute_latent_spectral_telemetry,
    compute_master_arrangement_correlation_with_master_automation, compute_perceptual_fingerprint,
    decode_audio_bytes, inspect_long_sample, parse_bwf_bext,
};
use forensic_types::{
    Blake3Hex, C2PA_AUDIT_ASSERTION_LABEL, Ed25519PublicKeyHex, FORENSIC_SCHEMA_VERSION,
    ForensicDigest, LongSampleSpectralEntry, SampleCategory, Sha256Hex, StemSplitForensics,
    StructuralIndicators, TrackKind, WarpMarkerPoint, to_canonical_json_bytes,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::atomic_io::read_file_bytes;
use crate::error::AuditorError;
use crate::registry_loader::{classify_session_plugins, load_and_verify_registry};

const MAX_EXTERNAL_SAMPLE_BYTES: u64 = 536_870_912;

/// Input parameters for a strictly offline zero-knowledge Ableton Live project audit.
#[derive(Debug, Clone)]
pub struct AuditProjectRequest {
    /// Ableton Live project root directory containing `.als`, `Backup/`, and `Samples/`.
    pub project_dir: PathBuf,
    /// Optional explicit main `.als` path (auto-discovered inside `project_dir` when `None`).
    pub als_file: Option<PathBuf>,
    /// Master exported audio file (`WAV`, `FLAC`, or `AIFF`).
    pub master_audio: PathBuf,
    /// Path to verified Strate B salted registry (`.bin` or `.json`).
    pub registry_path: PathBuf,
    /// Optional pinned authority `Ed25519` public key to validate the registry against.
    pub expected_authority_pubkey: Option<Ed25519PublicKeyHex>,
    /// UTC Unix timestamp recorded in `ForensicDigest`.
    pub audit_timestamp_utc: i64,
    /// Opt-in flag allowing read-only RAM decoding & C2PA/Welch inspection of unconsolidated external samples.
    pub resolve_external_samples: bool,
}

/// Actionable readiness recommendation produced by [`preflight_ableton_project`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PreflightRecommendation {
    /// Session is ready for direct offline audit.
    ReadyDirect,
    /// Unconsolidated external audio clips can be resolved directly in RAM via `--resolve-external-samples`.
    ResolveExternalAuto,
    /// Session is predominantly unfrozen MIDI/VST tracks; recommend freezing on a cloned copy before audit.
    RecommendFreezeCopilot,
}

/// Musician-facing guidance for a specific unfrozen MIDI/instrument track.
#[derive(Debug, Clone, Serialize)]
pub struct PreflightTrackAdvice {
    pub track_name: String,
    pub reason: &'static str,
    pub tip_fr: String,
    pub tip_en: String,
}

/// Fast read-only pre-audit diagnostic returned by `veridaw-cli preflight`.
#[derive(Debug, Clone, Serialize)]
pub struct PreflightReport {
    pub host_daw: String,
    pub host_version: String,
    pub active_midi_tracks: u32,
    pub active_audio_tracks: u32,
    pub backup_count: u32,
    pub backup_min_pointee_continuity: Option<f64>,
    pub consolidated_local_samples: usize,
    pub external_sample_refs_total: usize,
    pub external_sample_refs_resolvable: usize,
    pub active_midi_events_unrolled: usize,
    pub master_duration_seconds: Option<f64>,
    pub unfrozen_midi_tracks_estimate: u32,
    pub recommendation: PreflightRecommendation,
    pub message_fr: String,
    pub message_en: String,
    pub tracks_to_freeze: Vec<PreflightTrackAdvice>,
    pub internal_sequencer_tracks: Vec<String>,
    pub musician_summary_fr: String,
    pub musician_summary_en: String,
    pub musician_steps_fr: Vec<String>,
    pub musician_steps_en: Vec<String>,
}

/// Complete output of [`audit_ableton_project`].
#[derive(Debug, Clone)]
pub struct AuditProjectOutput {
    /// Validated zero-knowledge forensic digest (~15 KiB JSON).
    pub digest: ForensicDigest,
    /// Deterministically serialized canonical JSON bytes ready for export.
    pub canonical_json_bytes: Vec<u8>,
}

struct CachedAudioAsset {
    mono_samples: Vec<f64>,
    sample_rate_hz: u32,
    duration_seconds: f64,
    rms_sq: f64,
    valid_bwf_recorded: bool,
    long_entry: Option<LongSampleSpectralEntry>,
}

struct ClipAlignmentRef<'a> {
    cache_key: String,
    clip_start_beat: f64,
    clip_end_beat: f64,
    track_volume_linear: f64,
    track_volume_automation: &'a [(f64, f64)],
    warp_markers: &'a [WarpMarkerPoint],
    is_warped: bool,
    loop_on: bool,
    loop_start_beat: f64,
    loop_end_beat: f64,
    start_relative_beat: f64,
}

fn collect_tracks_to_freeze(
    parsed: &LocalParsedProject,
) -> (Vec<PreflightTrackAdvice>, Vec<String>) {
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
            tracks_to_freeze.push(PreflightTrackAdvice {
                track_name: tr.track_name.clone(),
                reason: "internal_sequencer_no_clips",
                tip_fr: "Séquenceur interne détecté (aucun clip MIDI sur la piste) : placez un clip MIDI vide sur la durée du morceau avant de faire clic droit → Geler la piste.".to_owned(),
                tip_en: "Internal sequencer detected (no MIDI clips on timeline): place an empty MIDI clip spanning the song before choosing Freeze Track.".to_owned(),
            });
        } else if tr.midi_clip_count > 0 && tr.active_device_count > 0 {
            tracks_to_freeze.push(PreflightTrackAdvice {
                track_name: tr.track_name.clone(),
                reason: "unfrozen_midi_synth",
                tip_fr: "Piste instrument non gelée : faites clic droit → Geler la piste (sur une copie Enregistrer sous… pour conserver toutes vos automations VST).".to_owned(),
                tip_en: "Unfrozen instrument track: right-click → Freeze Track (on a Save As… copy to keep all VST automations editable).".to_owned(),
            });
        }
    }
    (tracks_to_freeze, internal_sequencer_tracks)
}

/// Executes fast read-only project diagnostics before full correlation/signing.
pub fn preflight_ableton_project(
    project_dir: &Path,
    explicit_als: Option<&Path>,
    master_audio: Option<&Path>,
) -> Result<PreflightReport, AuditorError> {
    if !project_dir.is_dir() {
        return Err(AuditorError::InvalidProject(format!(
            "project directory does not exist: {}",
            project_dir.display()
        )));
    }
    let main_als_path = resolve_main_als_path(project_dir, explicit_als)?;
    let main_als_bytes = read_file_bytes(&main_als_path)?;
    let main_mtime_utc = file_mtime_unix(&main_als_path).unwrap_or(0);
    let backups = collect_backup_files(project_dir)?;
    let source = FsProjectSource::new(project_dir);
    let parsed = parse_project_local(&main_als_bytes, main_mtime_utc, &backups, &source)?;

    let master_duration_seconds = master_audio
        .filter(|p| p.is_file())
        .and_then(|p| read_file_bytes(p).ok())
        .and_then(|b| decode_audio_bytes(&b, AudioContainerHint::Auto).ok())
        .map(|d| d.format.duration_seconds);

    let (mut active_midi, mut active_audio) = (0_u32, 0_u32);
    for tr in &parsed.session.active_tracks {
        if tr.speaker_enabled && tr.routed_to_main_bus && tr.volume_linear > 0.0 {
            match tr.kind {
                TrackKind::Midi => active_midi = active_midi.saturating_add(1),
                TrackKind::Audio => active_audio = active_audio.saturating_add(1),
                _ => {}
            }
        }
    }
    let backup_count =
        u32::try_from(parsed.session.backup_chronology.len().saturating_sub(1)).unwrap_or(u32::MAX);
    let backup_min_pointee_continuity = parsed
        .session
        .backup_chronology
        .iter()
        .filter_map(|s| s.pointee_id_continuity_ratio)
        .reduce(f64::min);

    let ext_total = parsed.external_sample_refs.len();
    let ext_resolvable = parsed
        .external_sample_refs
        .iter()
        .filter(|ext| resolve_external_audio_path(project_dir, ext).is_some())
        .count();
    let consolidated = parsed.local_sample_assets.len();
    let freeze_count = parsed
        .local_sample_assets
        .iter()
        .filter(|a| a.category == SampleCategory::ProcessedFreeze)
        .count();

    let (tracks_to_freeze, internal_sequencer_tracks) = collect_tracks_to_freeze(&parsed);
    let unfrozen_est = if tracks_to_freeze.is_empty() {
        active_midi.saturating_sub(u32::try_from(freeze_count).unwrap_or(0))
    } else {
        u32::try_from(tracks_to_freeze.len()).unwrap_or(u32::MAX)
    };

    let (
        recommendation,
        message_fr,
        message_en,
        musician_summary_fr,
        musician_summary_en,
        musician_steps_fr,
        musician_steps_en,
    ) = classify_preflight(
        active_midi,
        active_audio,
        consolidated,
        ext_resolvable,
        unfrozen_est,
        &tracks_to_freeze,
        &internal_sequencer_tracks,
    );

    Ok(PreflightReport {
        host_daw: "Ableton Live".to_owned(),
        host_version: parsed.session.host_metadata.display_version(),
        active_midi_tracks: active_midi,
        active_audio_tracks: active_audio,
        backup_count,
        backup_min_pointee_continuity,
        consolidated_local_samples: consolidated,
        external_sample_refs_total: ext_total,
        external_sample_refs_resolvable: ext_resolvable,
        active_midi_events_unrolled: parsed.session.local_midi_activity.len(),
        master_duration_seconds,
        unfrozen_midi_tracks_estimate: unfrozen_est,
        recommendation,
        message_fr,
        message_en,
        tracks_to_freeze,
        internal_sequencer_tracks,
        musician_summary_fr,
        musician_summary_en,
        musician_steps_fr,
        musician_steps_en,
    })
}

fn classify_preflight(
    active_midi: u32,
    active_audio: u32,
    consolidated: usize,
    ext_resolvable: usize,
    unfrozen_est: u32,
    tracks_to_freeze: &[PreflightTrackAdvice],
    internal_sequencer_tracks: &[String],
) -> (
    PreflightRecommendation,
    String,
    String,
    String,
    String,
    Vec<String>,
    Vec<String>,
) {
    let available_audio = consolidated.saturating_add(ext_resolvable);
    let total_active_tracks = active_midi.saturating_add(active_audio).max(1);
    let dominant_unfrozen_synths = !tracks_to_freeze.is_empty()
        && unfrozen_est >= 2
        && u64::from(unfrozen_est) * 100 >= u64::from(total_active_tracks) * 35;
    if !internal_sequencer_tracks.is_empty()
        || dominant_unfrozen_synths
        || (active_midi > active_audio.saturating_mul(2) && available_audio < active_midi as usize)
    {
        let mut steps_fr = vec![
            "Dans Ableton Live, faites Fichier → Enregistrer le Set Live sous… pour créer une copie dédiée (vos automations VST d'origine restent 100 % intactes).".to_owned(),
        ];
        let mut steps_en = vec![
            "In Ableton Live, choose File → Save Live Set As… to work on a copy (keeping all original VST automations editable).".to_owned(),
        ];
        if !internal_sequencer_tracks.is_empty() {
            steps_fr.push(format!(
                "Piste(s) à séquenceur interne détectée(s) ({}) : ajoutez un clip MIDI vide sur la durée du morceau avant de geler pour éviter un export silencieux.",
                internal_sequencer_tracks.join(", ")
            ));
            steps_en.push(format!(
                "Internal-sequencer track(s) detected ({}): add an empty MIDI clip across the song timeline before freezing so the freeze audio is not silent.",
                internal_sequencer_tracks.join(", ")
            ));
        }
        steps_fr.push(format!(
            "Faites clic droit → Geler la piste sur les {} piste(s) instrument listée(s), puis sauvegardez (Ctrl+S).",
            tracks_to_freeze.len().max(unfrozen_est as usize)
        ));
        steps_en.push(format!(
            "Right-click → Freeze Track on the {} listed instrument track(s), then save (Ctrl+S / Cmd+S).",
            tracks_to_freeze.len().max(unfrozen_est as usize)
        ));

        let summary_fr = format!(
            "{} piste(s) instrument à geler dans Ableton Live avant la certification maximale (aucun risque pour votre session actuelle).",
            tracks_to_freeze.len().max(unfrozen_est as usize)
        );
        let summary_en = format!(
            "{} instrument track(s) should be frozen in Ableton Live before top-tier certification (your current session remains untouched).",
            tracks_to_freeze.len().max(unfrozen_est as usize)
        );
        (
            PreflightRecommendation::RecommendFreezeCopilot,
            summary_fr.clone(),
            summary_en.clone(),
            summary_fr,
            summary_en,
            steps_fr,
            steps_en,
        )
    } else if ext_resolvable > 0 {
        let msg_fr = format!(
            "Projet prêt ! {ext_resolvable} son(s) externe(s) seront lus automatiquement en mémoire sans modifier votre dossier."
        );
        let msg_en = format!(
            "Project ready! {ext_resolvable} external audio file(s) will be read safely in memory without modifying your folder."
        );
        (
            PreflightRecommendation::ResolveExternalAuto,
            msg_fr.clone(),
            msg_en.clone(),
            msg_fr,
            msg_en,
            vec![
                "Cliquez simplement sur « Analyser & Certifier » : Ableton Live reste intact."
                    .to_owned(),
            ],
            vec!["Simply click \"Analyze & Certify\": Ableton Live stays untouched.".to_owned()],
        )
    } else {
        let msg_fr = "Tout est prêt ! Vous pouvez lancer l'analyse directement sans ouvrir ni fermer Ableton Live.".to_owned();
        let msg_en = "Everything is ready! You can run the analysis right away without opening or closing Ableton Live.".to_owned();
        (
            PreflightRecommendation::ReadyDirect,
            msg_fr.clone(),
            msg_en.clone(),
            msg_fr,
            msg_en,
            vec!["Cliquez sur « Analyser & Certifier » pour obtenir votre certificat.".to_owned()],
            vec!["Click \"Analyze & Certify\" to generate your certification proof.".to_owned()],
        )
    }
}

/// Executes the complete offline local extraction pipeline and outputs a zero-knowledge [`ForensicDigest`].
pub fn audit_ableton_project(
    req: &AuditProjectRequest,
) -> Result<AuditProjectOutput, AuditorError> {
    if !req.project_dir.is_dir() {
        return Err(AuditorError::InvalidProject(format!(
            "project directory does not exist: {}",
            req.project_dir.display()
        )));
    }

    let main_als_path = resolve_main_als_path(&req.project_dir, req.als_file.as_deref())?;
    let main_als_bytes = read_file_bytes(&main_als_path)?;
    let main_mtime_utc = file_mtime_unix(&main_als_path).unwrap_or(req.audit_timestamp_utc);
    let backups = collect_backup_files(&req.project_dir)?;

    let source = FsProjectSource::new(&req.project_dir);
    let LocalParsedProject {
        session,
        local_sample_assets,
        external_sample_refs,
        master_volume_linear,
        master_volume_automation,
        local_track_diagnostics: _,
    } = parse_project_local(&main_als_bytes, main_mtime_utc, &backups, &source)?;

    let registry =
        load_and_verify_registry(&req.registry_path, req.expected_authority_pubkey.as_ref())?;
    let (plugin_classification, unclassified_plugin_uids) =
        classify_session_plugins(&session, &registry)?;

    let master_bytes = read_file_bytes(&req.master_audio)?;
    let master_decoded = decode_audio_bytes(&master_bytes, AudioContainerHint::Auto)?;
    let master_mono = master_decoded.mono_samples();
    let master_spectral_telemetry = compute_latent_spectral_telemetry(&master_decoded)?;
    let perceptual_fingerprint = compute_perceptual_fingerprint(&master_decoded).ok();

    let (sample_analysis, alignment_refs, external_fragments) = analyze_local_and_external_samples(
        req,
        &local_sample_assets,
        &external_sample_refs,
        &source,
    )?;
    let (r_global_correlation, band_correlations, stem_split_forensics) = compute_alignment(
        &master_mono,
        master_decoded.format.sample_rate_hz,
        &session,
        &alignment_refs,
        &sample_analysis.assets_by_path,
        master_volume_linear,
        &master_volume_automation,
    )?;

    let structural_indicators =
        build_structural_indicators(&session, &sample_analysis, stem_split_forensics);

    let digest = ForensicDigest {
        schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
        assertion_label: C2PA_AUDIT_ASSERTION_LABEL.to_owned(),
        audit_timestamp_utc: req.audit_timestamp_utc,
        pcm_audio_blake3: master_decoded.pcm_audio_blake3,
        pcm_format: master_decoded.format,
        als_project_tree_blake3: session.project_tree_blake3,
        extractor_version: env!("CARGO_PKG_VERSION").to_owned(),
        extractor_version_sha256: compute_extractor_version_sha256(),
        registry_version: registry.payload.registry_version,
        registry_salt_hex: registry.payload.salt_hex,
        host_daw: session.host_daw,
        host_version_major: session.host_metadata.major_version,
        host_version_minor: session.host_metadata.minor_version,
        plugin_classification,
        unclassified_plugin_uids,
        r_global_correlation,
        band_correlations,
        structural_indicators,
        master_spectral_telemetry,
        long_sample_telemetries: sample_analysis.long_entries,
        perceptual_fingerprint,
    };

    digest.validate()?;
    let canonical_json_bytes = to_canonical_json_bytes(&digest)?;
    assert_zero_knowledge_digest(
        &canonical_json_bytes,
        req,
        &local_sample_assets,
        &external_fragments,
    )?;

    Ok(AuditProjectOutput {
        digest,
        canonical_json_bytes,
    })
}

fn resolve_main_als_path(
    project_dir: &Path,
    explicit_als: Option<&Path>,
) -> Result<PathBuf, AuditorError> {
    if let Some(p) = explicit_als {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(AuditorError::InvalidProject(format!(
            "explicit --als path is not a file: {}",
            p.display()
        )));
    }

    let mut matches: Vec<PathBuf> = fs::read_dir(project_dir)
        .map_err(|err| AuditorError::Io(format!("read_dir({}): {err}", project_dir.display())))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("als"))
        })
        .collect();
    matches.sort();

    match matches.len() {
        1 => Ok(matches.remove(0)),
        0 => Err(AuditorError::InvalidProject(format!(
            "no .als project file found in {}",
            project_dir.display()
        ))),
        count => Err(AuditorError::InvalidProject(format!(
            "found {count} .als files in {}; specify --als explicitly",
            project_dir.display()
        ))),
    }
}

fn collect_backup_files(project_dir: &Path) -> Result<Vec<BackupFileInput>, AuditorError> {
    let backup_dir = project_dir.join("Backup");
    if !backup_dir.is_dir() {
        return Ok(Vec::new());
    }

    let mut files: Vec<PathBuf> = fs::read_dir(&backup_dir)
        .map_err(|err| AuditorError::Io(format!("read_dir({}): {err}", backup_dir.display())))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("als"))
        })
        .collect();
    files.sort();

    let mut out = Vec::with_capacity(files.len());
    for file_path in files {
        let name = file_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| AuditorError::InvalidProject("non-UTF8 backup filename".to_owned()))?;
        let bytes = read_file_bytes(&file_path)?;
        let fallback_mtime_utc = file_mtime_unix(&file_path);
        out.push(BackupFileInput {
            relative_path: format!("Backup/{name}"),
            bytes,
            fallback_mtime_utc,
        });
    }
    out.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(out)
}

fn file_mtime_unix(path: &Path) -> Option<i64> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let dur = modified.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(dur.as_secs()).ok()
}

struct SampleAnalysisSummary {
    assets_by_path: HashMap<String, CachedAudioAsset>,
    long_entries: Vec<LongSampleSpectralEntry>,
    valid_bwf_recorded_count: u32,
    preexisting_c2pa_generative_detected: bool,
    recorded_energy_ratio: f64,
    freeze_energy_ratio: f64,
    imported_energy_ratio: f64,
}

fn has_allowed_audio_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "wav" | "aif" | "aiff" | "flac"
            )
        })
}

fn join_relative_candidate(project_dir: &Path, raw_rel: &str) -> PathBuf {
    let normalized = raw_rel.replace('\\', "/");
    let mut path = project_dir.to_path_buf();
    for seg in normalized.trim().split('/') {
        if !seg.is_empty() && seg != "." {
            path.push(seg);
        }
    }
    path
}

fn resolve_external_audio_path(project_dir: &Path, ext: &ExternalSampleRef) -> Option<PathBuf> {
    if let Some(raw_abs) = &ext.raw_abs_path {
        let cand = PathBuf::from(raw_abs.trim());
        if cand.is_file() && has_allowed_audio_extension(&cand) {
            return Some(cand);
        }
    }
    if let Some(raw_rel) = &ext.raw_relative_path {
        let cand = join_relative_candidate(project_dir, raw_rel);
        if cand.is_file() && has_allowed_audio_extension(&cand) {
            return Some(cand);
        }
    }
    None
}

fn inspect_cached_audio(
    raw_bytes: &[u8],
    sample_id: &Blake3Hex,
    category: SampleCategory,
    state: &mut SampleInspectionAcc<'_>,
) -> Result<Option<CachedAudioAsset>, AuditorError> {
    let valid_bwf_recorded = if category == SampleCategory::Recorded {
        parse_bwf_bext(raw_bytes)?.is_some_and(|summary| summary.has_valid_temporal_coherence)
    } else {
        false
    };
    if valid_bwf_recorded {
        state.valid_bwf_recorded_count = state.valid_bwf_recorded_count.saturating_add(1);
    }

    let Ok(decoded) = decode_audio_bytes(raw_bytes, AudioContainerHint::Auto) else {
        return Ok(None);
    };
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
            sample_id.clone(),
            category,
        )?
    } else {
        None
    };
    if let Some(entry) = &long_entry {
        if entry.preexisting_c2pa_generative {
            state.preexisting_c2pa_generative_detected = true;
        }
        if state.seen_long_ids.insert(entry.sample_id_blake3.clone()) {
            state.long_entries.push(entry.clone());
        }
    }

    Ok(Some(CachedAudioAsset {
        mono_samples,
        sample_rate_hz: decoded.format.sample_rate_hz,
        duration_seconds: decoded.format.duration_seconds,
        rms_sq,
        valid_bwf_recorded,
        long_entry,
    }))
}

struct SampleInspectionAcc<'a> {
    long_entries: &'a mut Vec<LongSampleSpectralEntry>,
    seen_long_ids: &'a mut BTreeSet<Blake3Hex>,
    valid_bwf_recorded_count: u32,
    preexisting_c2pa_generative_detected: bool,
}

struct SampleAnalysisState<'a> {
    assets_by_path: HashMap<String, CachedAudioAsset>,
    long_entries: Vec<LongSampleSpectralEntry>,
    seen_long_ids: BTreeSet<Blake3Hex>,
    valid_bwf_recorded_count: u32,
    preexisting_c2pa_generative_detected: bool,
    alignment_refs: Vec<ClipAlignmentRef<'a>>,
    external_fragments: Vec<String>,
    rec_energy: f64,
    frz_energy: f64,
    imp_energy: f64,
    oth_energy: f64,
}

impl<'a> SampleAnalysisState<'a> {
    fn new() -> Self {
        Self {
            assets_by_path: HashMap::new(),
            long_entries: Vec::new(),
            seen_long_ids: BTreeSet::new(),
            valid_bwf_recorded_count: 0,
            preexisting_c2pa_generative_detected: false,
            alignment_refs: Vec::new(),
            external_fragments: Vec::new(),
            rec_energy: 0.0,
            frz_energy: 0.0,
            imp_energy: 0.0,
            oth_energy: 0.0,
        }
    }

    fn record_energy(&mut self, category: SampleCategory, gain_linear: f64, key: &str) {
        if let Some(cached) = self.assets_by_path.get(key) {
            let _ = (&cached.valid_bwf_recorded, &cached.long_entry);
            let gain_sq = gain_linear.max(0.0).powi(2);
            let energy = cached.rms_sq * cached.duration_seconds.max(0.0) * gain_sq;
            match category {
                SampleCategory::Recorded => self.rec_energy += energy,
                SampleCategory::ProcessedFreeze => self.frz_energy += energy,
                SampleCategory::Imported => self.imp_energy += energy,
                SampleCategory::Other => self.oth_energy += energy,
            }
        }
    }

    fn inspect_and_store(
        &mut self,
        key: &str,
        raw_bytes: &[u8],
        sample_id: &Blake3Hex,
        category: SampleCategory,
    ) -> Result<(), AuditorError> {
        let mut acc = SampleInspectionAcc {
            long_entries: &mut self.long_entries,
            seen_long_ids: &mut self.seen_long_ids,
            valid_bwf_recorded_count: self.valid_bwf_recorded_count,
            preexisting_c2pa_generative_detected: self.preexisting_c2pa_generative_detected,
        };
        let cached = inspect_cached_audio(raw_bytes, sample_id, category, &mut acc)?;
        self.valid_bwf_recorded_count = acc.valid_bwf_recorded_count;
        self.preexisting_c2pa_generative_detected = acc.preexisting_c2pa_generative_detected;
        if let Some(entry) = cached {
            self.assets_by_path.insert(key.to_owned(), entry);
        }
        Ok(())
    }

    fn into_summary(
        mut self,
    ) -> (
        SampleAnalysisSummary,
        Vec<ClipAlignmentRef<'a>>,
        Vec<String>,
    ) {
        self.long_entries
            .sort_by(|a, b| a.sample_id_blake3.cmp(&b.sample_id_blake3));
        let total = self.rec_energy + self.frz_energy + self.imp_energy + self.oth_energy;
        let (rec_r, frz_r, imp_r) = if total > 0.0 {
            (
                self.rec_energy / total,
                self.frz_energy / total,
                self.imp_energy / total,
            )
        } else {
            (0.0, 0.0, 0.0)
        };
        (
            SampleAnalysisSummary {
                assets_by_path: self.assets_by_path,
                long_entries: self.long_entries,
                valid_bwf_recorded_count: self.valid_bwf_recorded_count,
                preexisting_c2pa_generative_detected: self.preexisting_c2pa_generative_detected,
                recorded_energy_ratio: rec_r,
                freeze_energy_ratio: frz_r,
                imported_energy_ratio: imp_r,
            },
            self.alignment_refs,
            self.external_fragments,
        )
    }
}

fn analyze_local_and_external_samples<'a>(
    req: &AuditProjectRequest,
    local_assets: &'a [LocalSampleAsset],
    external_refs: &'a [ExternalSampleRef],
    source: &FsProjectSource,
) -> Result<
    (
        SampleAnalysisSummary,
        Vec<ClipAlignmentRef<'a>>,
        Vec<String>,
    ),
    AuditorError,
> {
    let mut state = SampleAnalysisState::new();

    for asset in local_assets {
        let key = format!("local:{}", asset.sanitized_rel_path.to_ascii_lowercase());
        if !state.assets_by_path.contains_key(&key)
            && let Some(raw_bytes) = source.read_relative(&asset.sanitized_rel_path)?
        {
            state.inspect_and_store(&key, &raw_bytes, &asset.sample_id_blake3, asset.category)?;
        }
        if state.assets_by_path.contains_key(&key) {
            state.record_energy(asset.category, asset.track_volume_linear, &key);
            state.alignment_refs.push(ClipAlignmentRef {
                cache_key: key,
                clip_start_beat: asset.clip_start_beat,
                clip_end_beat: asset.clip_end_beat,
                track_volume_linear: asset.track_volume_linear,
                track_volume_automation: &asset.track_volume_automation,
                warp_markers: &asset.warp_markers,
                is_warped: asset.is_warped,
                loop_on: asset.loop_on,
                loop_start_beat: asset.loop_start_beat,
                loop_end_beat: asset.loop_end_beat,
                start_relative_beat: asset.start_relative_beat,
            });
        }
    }

    if req.resolve_external_samples {
        for ext in external_refs {
            let Some(resolved_path) = resolve_external_audio_path(&req.project_dir, ext) else {
                continue;
            };
            if let Some(stem) = resolved_path.file_stem().and_then(|s| s.to_str())
                && stem.len() >= 5
            {
                state.external_fragments.push(stem.to_owned());
            }
            let key = format!("ext:{}", resolved_path.to_string_lossy());
            if !state.assets_by_path.contains_key(&key)
                && fs::metadata(&resolved_path).is_ok_and(|m| m.len() <= MAX_EXTERNAL_SAMPLE_BYTES)
                && let Ok(raw_bytes) = read_file_bytes(&resolved_path)
            {
                state.inspect_and_store(&key, &raw_bytes, &ext.sample_id_blake3, ext.category)?;
            }
            if state.assets_by_path.contains_key(&key) {
                state.record_energy(ext.category, ext.track_volume_linear, &key);
                state.alignment_refs.push(ClipAlignmentRef {
                    cache_key: key,
                    clip_start_beat: ext.clip_start_beat,
                    clip_end_beat: ext.clip_end_beat,
                    track_volume_linear: ext.track_volume_linear,
                    track_volume_automation: &ext.track_volume_automation,
                    warp_markers: &ext.warp_markers,
                    is_warped: ext.is_warped,
                    loop_on: ext.loop_on,
                    loop_start_beat: ext.loop_start_beat,
                    loop_end_beat: ext.loop_end_beat,
                    start_relative_beat: ext.start_relative_beat,
                });
            }
        }
    }

    Ok(state.into_summary())
}

fn compute_alignment(
    master_mono: &[f64],
    master_sample_rate_hz: u32,
    session: &forensic_types::NormalizedSession,
    alignment_refs: &[ClipAlignmentRef<'_>],
    assets_by_path: &HashMap<String, CachedAudioAsset>,
    master_volume_linear: f64,
    master_volume_automation: &[(f64, f64)],
) -> Result<
    (
        f64,
        forensic_types::BandCorrelations,
        Option<StemSplitForensics>,
    ),
    AuditorError,
> {
    let mut clips = Vec::new();
    for asset in alignment_refs {
        if let Some(cached) = assets_by_path.get(&asset.cache_key) {
            clips.push(ArrangementAudioClip {
                mono_samples: &cached.mono_samples,
                sample_rate_hz: cached.sample_rate_hz,
                start_beat: asset.clip_start_beat,
                end_beat: asset.clip_end_beat,
                sample_offset_seconds: 0.0,
                track_gain_linear: asset.track_volume_linear,
                volume_automation: asset.track_volume_automation,
                warp_markers: asset.warp_markers,
                is_warped: asset.is_warped,
                loop_on: asset.loop_on,
                loop_start_beat: asset.loop_start_beat,
                loop_end_beat: asset.loop_end_beat,
                start_relative_beat: asset.start_relative_beat,
            });
        }
    }
    let (r_global, bands) = compute_master_arrangement_correlation_with_master_automation(
        master_mono,
        master_sample_rate_hz,
        &session.tempo_automation,
        &clips,
        &session.local_midi_activity,
        master_volume_linear,
        master_volume_automation,
    )?;
    let stem_split_forensics = analyze_stem_split_forensics(
        master_mono,
        master_sample_rate_hz,
        &session.tempo_automation,
        &clips,
        bands.optimal_lag_seconds,
    )?;
    Ok((r_global, bands, stem_split_forensics))
}

fn compute_max_single_step_note_surge_ratio(
    backup_snapshot_count: u32,
    chronology: &[forensic_types::BackupDeltaSnapshot],
) -> Option<f64> {
    if backup_snapshot_count < 2 {
        return None;
    }
    let final_notes = chronology.last().map_or(0, |s| s.midi_note_events_count);
    if final_notes < 120 {
        return None;
    }
    let max_delta = chronology
        .iter()
        .skip(1)
        .filter_map(|s| u64::try_from(s.midi_note_events_delta).ok())
        .max()
        .unwrap_or(0);
    #[allow(clippy::cast_precision_loss)]
    Some(((max_delta as f64) / (final_notes as f64)).clamp(0.0, 1.0))
}

fn build_structural_indicators(
    session: &forensic_types::NormalizedSession,
    samples: &SampleAnalysisSummary,
    stem_split_forensics: Option<StemSplitForensics>,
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

    let backup_max_single_step_note_surge_ratio = compute_max_single_step_note_surge_ratio(
        backup_snapshot_count,
        &session.backup_chronology,
    );

    let mut active_midi_tracks = 0_u32;
    let mut active_audio_tracks = 0_u32;
    let mut active_return_tracks = 0_u32;
    let mut active_group_tracks = 0_u32;
    let mut total_automation_envelopes = 0_u64;
    let mut total_automation_points = 0_u64;
    let mut take_lanes_total_count = 0_u32;

    for tr in &session.active_tracks {
        let active = tr.speaker_enabled && tr.routed_to_main_bus && tr.volume_linear > 0.0;
        if active {
            match tr.kind {
                TrackKind::Midi => active_midi_tracks = active_midi_tracks.saturating_add(1),
                TrackKind::Audio => active_audio_tracks = active_audio_tracks.saturating_add(1),
                TrackKind::Return => active_return_tracks = active_return_tracks.saturating_add(1),
                TrackKind::Group => active_group_tracks = active_group_tracks.saturating_add(1),
                TrackKind::MasterOrMain => {}
            }
        }
        total_automation_envelopes =
            total_automation_envelopes.saturating_add(u64::from(tr.automation_envelope_count));
        total_automation_points = total_automation_points.saturating_add(tr.automation_point_count);
        take_lanes_total_count = take_lanes_total_count.saturating_add(tr.take_lane_count);
    }

    StructuralIndicators {
        topology_valid: session.topology.is_valid,
        topology_anomaly_count: u32::try_from(session.topology.anomalies.len()).unwrap_or(u32::MAX),
        next_pointee_id: session.topology.next_pointee_id,
        backup_snapshot_count,
        backup_distinct_timestamps_count,
        backup_non_monotonic_steps,
        backup_span_seconds,
        active_midi_tracks,
        active_audio_tracks,
        active_return_tracks,
        active_group_tracks,
        total_automation_envelopes,
        total_automation_points,
        midi_biometrics: session.midi_biometrics.clone(),
        recorded_energy_ratio: samples.recorded_energy_ratio,
        freeze_energy_ratio: samples.freeze_energy_ratio,
        imported_energy_ratio: samples.imported_energy_ratio,
        valid_bwf_recorded_count: samples.valid_bwf_recorded_count,
        take_lanes_total_count,
        long_samples_over_8s_count: u32::try_from(samples.long_entries.len()).unwrap_or(u32::MAX),
        preexisting_c2pa_generative_detected: samples.preexisting_c2pa_generative_detected,
        backup_min_pointee_continuity,
        stem_split_forensics,
        backup_max_single_step_note_surge_ratio,
    }
}

fn compute_extractor_version_sha256() -> Sha256Hex {
    let mut hasher = Sha256::new();
    hasher.update(b"veridaw-cli-auditor\0");
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b"\0");
    hasher.update(FORENSIC_SCHEMA_VERSION.as_bytes());
    hasher.update(b"\0");
    hasher.update(C2PA_AUDIT_ASSERTION_LABEL.as_bytes());
    Sha256Hex::from_bytes(hasher.finalize().into())
}

fn assert_zero_knowledge_digest(
    json_bytes: &[u8],
    req: &AuditProjectRequest,
    local_assets: &[LocalSampleAsset],
    external_fragments: &[String],
) -> Result<(), AuditorError> {
    let text = String::from_utf8_lossy(json_bytes).to_ascii_lowercase();
    if let Some(dir_name) = req.project_dir.file_name().and_then(|s| s.to_str())
        && dir_name.len() >= 5
        && text.contains(&dir_name.to_ascii_lowercase())
    {
        return Err(AuditorError::ZeroKnowledgeViolation(
            "project directory name leaked into ForensicDigest".to_owned(),
        ));
    }
    for asset in local_assets {
        if asset.sanitized_rel_path.len() >= 5
            && text.contains(&asset.sanitized_rel_path.to_ascii_lowercase())
        {
            return Err(AuditorError::ZeroKnowledgeViolation(
                "local sample relative path leaked into ForensicDigest".to_owned(),
            ));
        }
    }
    for frag in external_fragments {
        if frag.len() >= 5 && text.contains(&frag.to_ascii_lowercase()) {
            return Err(AuditorError::ZeroKnowledgeViolation(
                "external sample filename leaked into ForensicDigest".to_owned(),
            ));
        }
    }
    Ok(())
}
