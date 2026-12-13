//! Retroactive differential chronology analysis over `Backup/*.als` snapshots.

use crate::error::AbletonError;
use crate::gzip_guard::{MAX_ALS_DECOMPRESSED_BYTES, map_stream_io_error, open_bounded_als_stream};
use forensic_types::{BackupDeltaSnapshot, Blake3Hex};
use quick_xml::Reader;
use quick_xml::events::Event;
use std::collections::BTreeSet;
use time::PrimitiveDateTime;
use time::macros::format_description;

const MAX_SNAPSHOT_POINTEE_IDS: usize = 100_000;

/// Input descriptor for a single `Backup/` snapshot or intermediate `.als` version.
#[derive(Debug, Clone)]
pub struct BackupFileInput {
    pub relative_path: String,
    pub bytes: Vec<u8>,
    pub fallback_mtime_utc: Option<i64>,
}

/// Lightweight structural counts extracted from a single `.als` snapshot in streaming mode.
#[derive(Debug, Clone)]
pub struct SnapshotCounts {
    pub timestamp_utc: i64,
    pub snapshot_blake3: Blake3Hex,
    pub midi_tracks_count: u32,
    pub audio_tracks_count: u32,
    pub return_tracks_count: u32,
    pub group_tracks_count: u32,
    pub has_master_or_main_track: bool,
    pub midi_note_events_count: u64,
    pub automation_envelopes_count: u64,
    pub observed_pointee_ids: BTreeSet<u64>,
}

/// Parses an Ableton Backup timestamp suffix `[YYYY-MM-DD HHMMSS]` from a relative filename.
#[must_use]
pub fn parse_ableton_backup_timestamp(relative_path: &str) -> Option<i64> {
    let start = relative_path.rfind('[')?;
    let end = relative_path[start..].find(']')? + start;
    let inner = relative_path.get(start + 1..end)?.trim();
    let fmt = format_description!("[year]-[month]-[day] [hour][minute][second]");
    let dt = PrimitiveDateTime::parse(inner, &fmt).ok()?;
    Some(dt.assume_utc().unix_timestamp())
}

/// Streams a single `.als` snapshot to count tracks, MIDI notes, and automation envelopes.
pub fn scan_snapshot_counts(
    als_bytes: &[u8],
    timestamp_utc: i64,
    limit_bytes: u64,
) -> Result<SnapshotCounts, AbletonError> {
    let stream = open_bounded_als_stream(als_bytes, limit_bytes)?;
    let mut reader = Reader::from_reader(stream);
    reader.config_mut().trim_text(true);

    let mut buf = Vec::with_capacity(4096);
    let mut midi_tracks: u32 = 0;
    let mut audio_tracks: u32 = 0;
    let mut return_tracks: u32 = 0;
    let mut group_tracks: u32 = 0;
    let mut has_master_or_main = false;
    let mut midi_notes: u64 = 0;
    let mut automation_envelopes: u64 = 0;
    let mut observed_pointee_ids: BTreeSet<u64> = BTreeSet::new();
    let mut saw_ableton_root = false;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => return Err(AbletonError::ForbiddenXmlEntity),
            Ok(Event::GeneralRef(ref g)) => {
                if !crate::xml_parser::is_allowed_xml_general_ref(g.as_ref()) {
                    return Err(AbletonError::ForbiddenXmlEntity);
                }
            }
            Ok(Event::Start(ref e) | Event::Empty(ref e)) => match e.name().as_ref() {
                "Ableton" => saw_ableton_root = true,
                "MidiTrack" => midi_tracks = midi_tracks.saturating_add(1),
                "AudioTrack" => audio_tracks = audio_tracks.saturating_add(1),
                "ReturnTrack" => return_tracks = return_tracks.saturating_add(1),
                "GroupTrack" => group_tracks = group_tracks.saturating_add(1),
                "MasterTrack" | "MainTrack" => has_master_or_main = true,
                "MidiNoteEvent" => midi_notes = midi_notes.saturating_add(1),
                "AutomationEnvelope" => {
                    automation_envelopes = automation_envelopes.saturating_add(1);
                }
                "Pointee" if observed_pointee_ids.len() < MAX_SNAPSHOT_POINTEE_IDS => {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "Id"
                            && let Ok(id) = attr.value.as_ref().trim().parse::<u64>()
                        {
                            observed_pointee_ids.insert(id);
                        }
                    }
                }
                "PointeeId" if observed_pointee_ids.len() < MAX_SNAPSHOT_POINTEE_IDS => {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "Value"
                            && let Ok(id) = attr.value.as_ref().trim().parse::<u64>()
                        {
                            observed_pointee_ids.insert(id);
                        }
                    }
                }
                _ => {}
            },
            Err(quick_xml::Error::Io(ref io_err)) => {
                return Err(map_stream_io_error(io_err, limit_bytes));
            }
            Err(e) => return Err(AbletonError::MalformedXml(e.to_string())),
            _ => {}
        }
        buf.clear();
    }

    if !saw_ableton_root {
        return Err(AbletonError::InvalidRootElement(
            "missing <Ableton> root in snapshot".to_owned(),
        ));
    }

    let snapshot_blake3 = reader.into_inner().into_inner().into_blake3_hex();
    Ok(SnapshotCounts {
        timestamp_utc,
        snapshot_blake3,
        midi_tracks_count: midi_tracks,
        audio_tracks_count: audio_tracks,
        return_tracks_count: return_tracks,
        group_tracks_count: group_tracks,
        has_master_or_main_track: has_master_or_main,
        midi_note_events_count: midi_notes,
        automation_envelopes_count: automation_envelopes,
        observed_pointee_ids,
    })
}

fn signed_delta_u32(curr: u32, prev: u32) -> i32 {
    i32::try_from(curr).unwrap_or(i32::MAX) - i32::try_from(prev).unwrap_or(i32::MAX)
}

fn signed_delta_u64(curr: u64, prev: u64) -> i64 {
    i64::try_from(curr).unwrap_or(i64::MAX) - i64::try_from(prev).unwrap_or(i64::MAX)
}

/// Builds chronological differential snapshots across `Backup/*.als` and the current `.als`.
pub fn compute_backup_chronology(
    backups: &[BackupFileInput],
    main_snapshot: SnapshotCounts,
) -> Result<Vec<BackupDeltaSnapshot>, AbletonError> {
    let mut parsed_backups = Vec::with_capacity(backups.len() + 1);
    for (idx, item) in backups.iter().enumerate() {
        let ts = parse_ableton_backup_timestamp(&item.relative_path)
            .or(item.fallback_mtime_utc)
            .unwrap_or_else(|| i64::try_from(idx).unwrap_or(0));
        let counts = scan_snapshot_counts(&item.bytes, ts, MAX_ALS_DECOMPRESSED_BYTES)?;
        parsed_backups.push(counts);
    }

    parsed_backups.sort_by(|a, b| {
        a.timestamp_utc
            .cmp(&b.timestamp_utc)
            .then_with(|| a.snapshot_blake3.cmp(&b.snapshot_blake3))
    });
    parsed_backups.push(main_snapshot);

    let mut deltas = Vec::with_capacity(parsed_backups.len());
    let mut prev: Option<&SnapshotCounts> = None;
    for curr in &parsed_backups {
        let (midi_d, audio_d, ret_d, grp_d, notes_d, env_d, non_mono, continuity_ratio) = match prev
        {
            None => (0, 0, 0, 0, 0, 0, false, None),
            Some(p) => {
                let md = signed_delta_u32(curr.midi_tracks_count, p.midi_tracks_count);
                let ad = signed_delta_u32(curr.audio_tracks_count, p.audio_tracks_count);
                let rd = signed_delta_u32(curr.return_tracks_count, p.return_tracks_count);
                let gd = signed_delta_u32(curr.group_tracks_count, p.group_tracks_count);
                let nd = signed_delta_u64(curr.midi_note_events_count, p.midi_note_events_count);
                let ed = signed_delta_u64(
                    curr.automation_envelopes_count,
                    p.automation_envelopes_count,
                );
                let content_changed = curr.snapshot_blake3 != p.snapshot_blake3;
                let has_negative = md < 0 || ad < 0 || rd < 0 || gd < 0 || nd < 0 || ed < 0;
                let mixed_sign = (md > 0 || ad > 0 || nd > 0 || ed > 0) && has_negative;
                let ratio = if p.observed_pointee_ids.is_empty() {
                    None
                } else {
                    let intersection = p
                        .observed_pointee_ids
                        .intersection(&curr.observed_pointee_ids)
                        .count();
                    #[allow(clippy::cast_precision_loss)]
                    Some(intersection as f64 / p.observed_pointee_ids.len() as f64)
                };
                (
                    md,
                    ad,
                    rd,
                    gd,
                    nd,
                    ed,
                    has_negative || mixed_sign || (content_changed && nd == 0 && ed != 0),
                    ratio,
                )
            }
        };

        deltas.push(BackupDeltaSnapshot {
            snapshot_timestamp_utc: curr.timestamp_utc,
            snapshot_blake3: curr.snapshot_blake3.clone(),
            midi_tracks_count: curr.midi_tracks_count,
            audio_tracks_count: curr.audio_tracks_count,
            return_tracks_count: curr.return_tracks_count,
            group_tracks_count: curr.group_tracks_count,
            has_master_or_main_track: curr.has_master_or_main_track,
            midi_tracks_delta: midi_d,
            audio_tracks_delta: audio_d,
            return_tracks_delta: ret_d,
            group_tracks_delta: grp_d,
            midi_note_events_count: curr.midi_note_events_count,
            midi_note_events_delta: notes_d,
            automation_envelopes_count: curr.automation_envelopes_count,
            automation_envelopes_delta: env_d,
            is_non_monotonic_step: non_mono,
            pointee_id_continuity_ratio: continuity_ratio,
        });
        prev = Some(curr);
    }

    Ok(deltas)
}
