//! Streaming, `XXE`-safe, `GZIP`-bounded forensic parser for Ableton Live 10, 11, and 12.
//!
//! Compiles natively and for `wasm32-unknown-unknown`.

#![forbid(unsafe_code)]

pub mod backup_diff;
pub mod error;
pub mod gzip_guard;
pub mod midi_biometrics;
pub mod plugin_extract;
pub mod sample_extract;
pub mod topology;
pub mod xml_parser;

#[cfg(test)]
mod fixtures;

use backup_diff::{BackupFileInput, compute_backup_chronology_with_plugins};
pub use error::AbletonError;
use forensic_types::{
    Blake3Hex, FORENSIC_SCHEMA_VERSION, HostDawKind, LocalMidiActivityEvent,
    MidiBiometricsAggregate, NormalizedSession,
};
pub use gzip_guard::MAX_ALS_DECOMPRESSED_BYTES;
use midi_biometrics::MidiBiometricsAccumulator;
pub use plugin_extract::LocalTrackDiagnostic;
use plugin_extract::{
    build_local_track_diagnostics, build_track_summaries, evaluate_track_activity,
    extract_plugins_with_midi_aux, sanitize_relative_path,
};
use sample_extract::finalize_sample_provenances_and_externals;
pub use sample_extract::{ExternalSampleRef, LocalSampleAsset};
use std::collections::{BTreeMap, BTreeSet};
use xml_parser::{ParsedAlsDocument, parse_als_stream_with_limit};

#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

/// Abstract project asset provider shared across native CLI (`FsProjectSource`) and browser WASM (`InMemoryProjectSource`).
pub trait ProjectSource {
    /// Reads a project-relative asset (such as `.amxd` or sample bytes) if present.
    fn read_relative(&self, sanitized_rel_path: &str) -> Result<Option<Vec<u8>>, AbletonError>;
}

/// In-memory project asset provider suitable for unit tests and browser File System Access sandboxes.
#[derive(Debug, Default, Clone)]
pub struct InMemoryProjectSource {
    files: BTreeMap<String, Vec<u8>>,
}

impl InMemoryProjectSource {
    /// Creates an empty in-memory project tree.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a relative asset path after validating against traversal attempts.
    pub fn insert(&mut self, rel_path: &str, bytes: Vec<u8>) -> Result<(), AbletonError> {
        let clean = sanitize_relative_path(rel_path)?;
        self.files.insert(clean, bytes);
        Ok(())
    }
}

impl ProjectSource for InMemoryProjectSource {
    fn read_relative(&self, sanitized_rel_path: &str) -> Result<Option<Vec<u8>>, AbletonError> {
        let clean = sanitize_relative_path(sanitized_rel_path)?;
        Ok(self.files.get(&clean).cloned())
    }
}

/// Read-only native filesystem provider anchored at an Ableton Live project directory.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct FsProjectSource {
    project_root: std::path::PathBuf,
}

#[cfg(not(target_arch = "wasm32"))]
impl FsProjectSource {
    /// Wraps a read-only project root directory.
    #[must_use]
    pub fn new(project_root: impl AsRef<Path>) -> Self {
        Self {
            project_root: project_root.as_ref().to_path_buf(),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl ProjectSource for FsProjectSource {
    fn read_relative(&self, sanitized_rel_path: &str) -> Result<Option<Vec<u8>>, AbletonError> {
        let clean = sanitize_relative_path(sanitized_rel_path)?;
        let mut target = self.project_root.clone();
        for seg in clean.split('/') {
            target.push(seg);
        }
        if !target.exists() || !target.is_file() {
            return Ok(None);
        }
        // Prevent symlink escapes outside `project_root`.
        let canon_root = std::fs::canonicalize(&self.project_root)
            .map_err(|e| AbletonError::SourceIo(e.to_string()))?;
        let canon_file =
            std::fs::canonicalize(&target).map_err(|e| AbletonError::SourceIo(e.to_string()))?;
        if !canon_file.starts_with(&canon_root) {
            return Err(AbletonError::PathTraversalAttempt(
                sanitized_rel_path.to_owned(),
            ));
        }
        let bytes =
            std::fs::read(&canon_file).map_err(|e| AbletonError::SourceIo(e.to_string()))?;
        Ok(Some(bytes))
    }
}

fn compute_project_tree_blake3(
    main_als_hash: &Blake3Hex,
    backups: &[BackupFileInput],
) -> Blake3Hex {
    let mut entries: BTreeMap<String, Blake3Hex> = BTreeMap::new();
    entries.insert("main.als".to_owned(), main_als_hash.clone());
    for b in backups {
        let h = Blake3Hex::from_bytes(*blake3::hash(&b.bytes).as_bytes());
        let key =
            sanitize_relative_path(&b.relative_path).unwrap_or_else(|_| b.relative_path.clone());
        entries.insert(key, h);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"VERIDAW-ALS-TREE-V1\0");
    for (k, v) in entries {
        hasher.update(k.as_bytes());
        hasher.update(b"\0");
        hasher.update(v.as_str().as_bytes());
        hasher.update(b"\n");
    }
    Blake3Hex::from_bytes(*hasher.finalize().as_bytes())
}

/// Parses a single `.als` byte payload without backup snapshots or external asset files.
pub fn parse_als_bytes(
    main_als_bytes: &[u8],
    main_timestamp_utc: i64,
) -> Result<NormalizedSession, AbletonError> {
    let empty_source = InMemoryProjectSource::new();
    parse_project_with_limit(
        main_als_bytes,
        main_timestamp_utc,
        &[],
        &empty_source,
        MAX_ALS_DECOMPRESSED_BYTES,
    )
}

/// Parses a complete Ableton Live project (main `.als`, `Backup/` snapshots, and project assets).
pub fn parse_project<S: ProjectSource>(
    main_als_bytes: &[u8],
    main_timestamp_utc: i64,
    backups: &[BackupFileInput],
    source: &S,
) -> Result<NormalizedSession, AbletonError> {
    parse_project_with_limit(
        main_als_bytes,
        main_timestamp_utc,
        backups,
        source,
        MAX_ALS_DECOMPRESSED_BYTES,
    )
}

/// Complete local parse result combining the exportable [`NormalizedSession`] with RAM-only sample asset links.
#[derive(Debug, Clone)]
pub struct LocalParsedProject {
    /// Host-agnostic zero-knowledge session structure.
    pub session: NormalizedSession,
    /// RAM-only local file mappings for referenced active audio clips (never exported).
    pub local_sample_assets: Vec<LocalSampleAsset>,
    /// RAM-only unconsolidated external sample links outside `project_root` (never exported).
    pub external_sample_refs: Vec<ExternalSampleRef>,
    /// Linear mixer gain of the `Master`/`Main` track (RAM only).
    pub master_volume_linear: f64,
    /// Mixer volume automation breakpoints `(beat, linear_gain)` of the `Master`/`Main` track (RAM only).
    pub master_volume_automation: Vec<(f64, f64)>,
    /// RAM-only local track diagnostics with track names and clip counts (never exported).
    pub local_track_diagnostics: Vec<LocalTrackDiagnostic>,
}

/// Parses a complete Ableton Live project into both the [`NormalizedSession`] and local sample asset references.
pub fn parse_project_local<S: ProjectSource>(
    main_als_bytes: &[u8],
    main_timestamp_utc: i64,
    backups: &[BackupFileInput],
    source: &S,
) -> Result<LocalParsedProject, AbletonError> {
    parse_project_local_with_limit(
        main_als_bytes,
        main_timestamp_utc,
        backups,
        source,
        MAX_ALS_DECOMPRESSED_BYTES,
    )
}

/// Parses a complete Ableton Live project using an explicit per-file decompressed byte limit.
pub fn parse_project_with_limit<S: ProjectSource>(
    main_als_bytes: &[u8],
    main_timestamp_utc: i64,
    backups: &[BackupFileInput],
    source: &S,
    decompressed_limit_bytes: u64,
) -> Result<NormalizedSession, AbletonError> {
    Ok(parse_project_local_with_limit(
        main_als_bytes,
        main_timestamp_utc,
        backups,
        source,
        decompressed_limit_bytes,
    )?
    .session)
}

fn parse_midi_in_source_track_id(target: &str) -> Option<u64> {
    let rest = target.strip_prefix("MidiIn/Track.")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

/// Parses a complete Ableton Live project with local asset mappings and an explicit decompressed limit.
fn collect_midi_biometrics_and_activity(
    parsed: &ParsedAlsDocument,
    active_flags: &[bool],
) -> (MidiBiometricsAggregate, Vec<LocalMidiActivityEvent>) {
    let fed_midi_source_ids: BTreeSet<u64> = parsed
        .tracks
        .iter()
        .filter_map(|consumer| parse_midi_in_source_track_id(&consumer.midi_in_target))
        .collect();

    let mut bio = MidiBiometricsAccumulator::new();
    for note in &parsed.pending_notes {
        if active_flags
            .get(note.track_index as usize)
            .copied()
            .unwrap_or(false)
        {
            let mut enriched = note.clone();
            let mut emit_activity = true;
            if let Some(tr) = parsed.tracks.get(note.track_index as usize) {
                enriched.track_volume_linear = tr.volume_linear;
                let feeds_downstream_track = tr.midi_out_target.starts_with("MidiOut/Track.")
                    || tr
                        .xml_track_id
                        .is_some_and(|id| fed_midi_source_ids.contains(&id));
                emit_activity = !tr.is_frozen && !feeds_downstream_track;
            }
            bio.record_note_with_activity(&enriched, emit_activity);
        }
    }
    for (&track_idx, &mpe_count) in &parsed.pending_mpe_by_track {
        if active_flags
            .get(track_idx as usize)
            .copied()
            .unwrap_or(false)
        {
            bio.record_mpe_events(mpe_count);
        }
    }
    bio.finalize()
}

pub fn parse_project_local_with_limit<S: ProjectSource>(
    main_als_bytes: &[u8],
    main_timestamp_utc: i64,
    backups: &[BackupFileInput],
    source: &S,
    decompressed_limit_bytes: u64,
) -> Result<LocalParsedProject, AbletonError> {
    let parsed =
        parse_als_stream_with_limit(main_als_bytes, main_timestamp_utc, decompressed_limit_bytes)?;

    let project_tree_blake3 =
        compute_project_tree_blake3(&parsed.main_snapshot.snapshot_blake3, backups);
    let active_flags = evaluate_track_activity(&parsed.tracks);
    let active_tracks = build_track_summaries(&parsed.tracks, &active_flags);
    let (midi_biometrics, local_midi_activity) =
        collect_midi_biometrics_and_activity(&parsed, &active_flags);

    let (backup_chronology, backup_plugin_uids) =
        compute_backup_chronology_with_plugins(backups, parsed.main_snapshot, |rel| {
            source.read_relative(rel)
        })?;

    let (active_plugins, aux_plugin_uids) =
        extract_plugins_with_midi_aux(&parsed.tracks, &active_flags, |rel| {
            source.read_relative(rel)
        })?;
    let active_uid_set: BTreeSet<&str> = active_plugins
        .iter()
        .map(|p| p.canonical_uid.as_str())
        .collect();
    let historical_and_aux_plugin_uids: Vec<String> = aux_plugin_uids
        .into_iter()
        .chain(backup_plugin_uids)
        .filter(|uid| !active_uid_set.contains(uid.as_str()))
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();

    let track_has_take_lanes: Vec<bool> = parsed
        .tracks
        .iter()
        .map(|t| t.take_lane_count > 0)
        .collect();
    let track_volumes: Vec<f64> = parsed.tracks.iter().map(|t| t.volume_linear).collect();
    let track_volume_automations: Vec<Vec<(f64, f64)>> = parsed
        .tracks
        .iter()
        .map(|t| t.volume_automation_points.clone())
        .collect();
    let (sample_provenances, local_sample_assets, external_sample_refs) =
        finalize_sample_provenances_and_externals(
            &parsed.raw_audio_clips,
            &active_flags,
            &track_has_take_lanes,
            &track_volumes,
            &track_volume_automations,
            |rel| source.read_relative(rel),
        )?;

    let local_track_diagnostics = build_local_track_diagnostics(&parsed.tracks);
    let session = NormalizedSession {
        schema_version: FORENSIC_SCHEMA_VERSION.to_owned(),
        host_daw: HostDawKind::AbletonLive,
        host_metadata: parsed.host_metadata,
        project_tree_blake3,
        topology: parsed.topology,
        backup_chronology,
        active_tracks,
        midi_biometrics,
        active_plugins,
        sample_provenances,
        tempo_automation: parsed.tempo_automation,
        local_midi_activity,
        historical_and_aux_plugin_uids,
    };
    session.validate()?;
    Ok(LocalParsedProject {
        session,
        local_sample_assets,
        external_sample_refs,
        master_volume_linear: parsed.master_volume_linear,
        master_volume_automation: parsed.master_volume_automation,
        local_track_diagnostics,
    })
}
