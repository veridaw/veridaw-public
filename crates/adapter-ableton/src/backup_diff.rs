//! Retroactive differential chronology analysis over `Backup/*.als` snapshots.

use crate::error::AbletonError;
use crate::gzip_guard::{MAX_ALS_DECOMPRESSED_BYTES, map_stream_io_error, open_bounded_als_stream};
use crate::plugin_extract::{format_au_component, resolve_max_for_live_uid};
use forensic_types::{BackupDeltaSnapshot, Blake3Hex};
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use std::collections::BTreeSet;
use time::PrimitiveDateTime;
use time::macros::format_description;

const MAX_SNAPSHOT_POINTEE_IDS: usize = 100_000;
const MAX_SNAPSHOT_PLUGIN_UIDS: usize = 4_096;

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
    pub observed_plugin_uids: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackupPluginSubkind {
    Vst2,
    Vst3,
    Au,
    M4l,
}

#[derive(Debug, Clone)]
struct BackupPluginCapture {
    kind: BackupPluginSubkind,
    depth: usize,
    vst2_uid: Option<i32>,
    vst3_fields: [Option<i32>; 4],
    au_mfr: String,
    au_type: String,
    au_sub: String,
    m4l_rel_path: Option<String>,
    m4l_path_parts: Vec<String>,
    m4l_name: Option<String>,
}

impl BackupPluginCapture {
    fn new(kind: BackupPluginSubkind, depth: usize) -> Self {
        Self {
            kind,
            depth,
            vst2_uid: None,
            vst3_fields: [None; 4],
            au_mfr: String::new(),
            au_type: String::new(),
            au_sub: String::new(),
            m4l_rel_path: None,
            m4l_path_parts: Vec::new(),
            m4l_name: None,
        }
    }

    fn finalize<F>(self, read_asset: &mut F) -> Option<String>
    where
        F: FnMut(&str) -> Result<Option<Vec<u8>>, AbletonError>,
    {
        match self.kind {
            BackupPluginSubkind::Vst2 => {
                let raw = self.vst2_uid?;
                let u = u32::from_ne_bytes(raw.to_ne_bytes());
                Some(format!("vst2:{u:08x}"))
            }
            BackupPluginSubkind::Vst3 => {
                let f0 = u32::from_ne_bytes(self.vst3_fields[0]?.to_ne_bytes());
                let f1 = u32::from_ne_bytes(self.vst3_fields[1]?.to_ne_bytes());
                let f2 = u32::from_ne_bytes(self.vst3_fields[2]?.to_ne_bytes());
                let f3 = u32::from_ne_bytes(self.vst3_fields[3]?.to_ne_bytes());
                Some(format!("vst3:{f0:08x}-{f1:08x}-{f2:08x}-{f3:08x}"))
            }
            BackupPluginSubkind::Au => {
                if self.au_mfr.is_empty() && self.au_type.is_empty() && self.au_sub.is_empty() {
                    return None;
                }
                Some(format!(
                    "au:{}:{}:{}",
                    format_au_component(&self.au_mfr),
                    format_au_component(&self.au_type),
                    format_au_component(&self.au_sub),
                ))
            }
            BackupPluginSubkind::M4l => {
                let resolved_rel = self.m4l_rel_path.or_else(|| {
                    if self.m4l_path_parts.is_empty() && self.m4l_name.is_none() {
                        None
                    } else {
                        let mut parts = self.m4l_path_parts;
                        if let Some(name) = self.m4l_name {
                            parts.push(name);
                        }
                        Some(parts.join("/"))
                    }
                });
                resolve_max_for_live_uid(resolved_rel.as_deref(), read_asset)
                    .ok()
                    .map(|(uid, _)| uid)
            }
        }
    }
}

fn read_snapshot_attr(e: &BytesStart<'_>, key: &str) -> Result<Option<String>, AbletonError> {
    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|err| AbletonError::MalformedXml(err.to_string()))?;
        if attr.key.as_ref() == key {
            let val = attr
                .normalized_value(XmlVersion::Explicit1_0)
                .map_err(|_| AbletonError::ForbiddenXmlEntity)?;
            return Ok(Some(val.into_owned()));
        }
    }
    Ok(None)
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

/// Streams a single `.als` snapshot to count tracks, MIDI notes, automation envelopes, and plugins.
pub fn scan_snapshot_counts(
    als_bytes: &[u8],
    timestamp_utc: i64,
    limit_bytes: u64,
) -> Result<SnapshotCounts, AbletonError> {
    scan_snapshot_counts_with_assets(als_bytes, timestamp_utc, limit_bytes, |_| Ok(None))
}

/// Streams a single `.als` snapshot with optional local asset resolution for Max for Live `.amxd`.
#[derive(Default)]
struct SnapshotScanAcc {
    midi_tracks: u32,
    audio_tracks: u32,
    return_tracks: u32,
    group_tracks: u32,
    has_master_or_main: bool,
    midi_notes: u64,
    automation_envelopes: u64,
    observed_pointee_ids: BTreeSet<u64>,
    observed_plugin_uids: BTreeSet<String>,
    plugin_stack: Vec<BackupPluginCapture>,
    depth: usize,
    saw_ableton_root: bool,
}

impl SnapshotScanAcc {
    fn record_pointee_id(&mut self, e: &BytesStart<'_>, attr: &str) -> Result<(), AbletonError> {
        if self.observed_pointee_ids.len() < MAX_SNAPSHOT_POINTEE_IDS
            && let Some(id) =
                read_snapshot_attr(e, attr)?.and_then(|s| s.trim().parse::<u64>().ok())
        {
            self.observed_pointee_ids.insert(id);
        }
        Ok(())
    }

    fn handle_common_tag(&mut self, tag: &str, e: &BytesStart<'_>) -> Result<bool, AbletonError> {
        match tag {
            "Ableton" => self.saw_ableton_root = true,
            "MidiTrack" => self.midi_tracks = self.midi_tracks.saturating_add(1),
            "AudioTrack" => self.audio_tracks = self.audio_tracks.saturating_add(1),
            "ReturnTrack" => self.return_tracks = self.return_tracks.saturating_add(1),
            "GroupTrack" => self.group_tracks = self.group_tracks.saturating_add(1),
            "MasterTrack" | "MainTrack" => self.has_master_or_main = true,
            "MidiNoteEvent" => self.midi_notes = self.midi_notes.saturating_add(1),
            "AutomationEnvelope" => {
                self.automation_envelopes = self.automation_envelopes.saturating_add(1);
            }
            "Pointee" => self.record_pointee_id(e, "Id")?,
            "PointeeId" => self.record_pointee_id(e, "Value")?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn handle_start(&mut self, tag: &str, e: &BytesStart<'_>) -> Result<(), AbletonError> {
        self.depth = self.depth.saturating_add(1);
        if self.handle_common_tag(tag, e)? {
            return Ok(());
        }
        match tag {
            "VstPluginInfo" => self.plugin_stack.push(BackupPluginCapture::new(
                BackupPluginSubkind::Vst2,
                self.depth,
            )),
            "Vst3PluginInfo" => self.plugin_stack.push(BackupPluginCapture::new(
                BackupPluginSubkind::Vst3,
                self.depth,
            )),
            "AuPluginInfo" => self.plugin_stack.push(BackupPluginCapture::new(
                BackupPluginSubkind::Au,
                self.depth,
            )),
            "MxDeviceInstrument" | "MxDeviceAudioEffect" | "MxDeviceMidiEffect" => {
                self.plugin_stack.push(BackupPluginCapture::new(
                    BackupPluginSubkind::M4l,
                    self.depth,
                ));
            }
            _ => handle_plugin_inner_tag(tag, e, self.plugin_stack.last_mut())?,
        }
        Ok(())
    }

    fn handle_empty(&mut self, tag: &str, e: &BytesStart<'_>) -> Result<(), AbletonError> {
        if !self.handle_common_tag(tag, e)? {
            handle_plugin_inner_tag(tag, e, self.plugin_stack.last_mut())?;
        }
        Ok(())
    }

    fn handle_end<F>(&mut self, read_asset: &mut F)
    where
        F: FnMut(&str) -> Result<Option<Vec<u8>>, AbletonError>,
    {
        if self
            .plugin_stack
            .last()
            .is_some_and(|p| p.depth == self.depth)
            && let Some(finished) = self.plugin_stack.pop()
            && self.observed_plugin_uids.len() < MAX_SNAPSHOT_PLUGIN_UIDS
            && let Some(uid) = finished.finalize(read_asset)
        {
            self.observed_plugin_uids.insert(uid);
        }
        self.depth = self.depth.saturating_sub(1);
    }
}

pub fn scan_snapshot_counts_with_assets<F>(
    als_bytes: &[u8],
    timestamp_utc: i64,
    limit_bytes: u64,
    mut read_asset: F,
) -> Result<SnapshotCounts, AbletonError>
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, AbletonError>,
{
    let stream = open_bounded_als_stream(als_bytes, limit_bytes)?;
    let mut reader = Reader::from_reader(stream);
    reader.config_mut().trim_text(true);

    let mut buf = Vec::with_capacity(4096);
    let mut acc = SnapshotScanAcc::default();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => return Err(AbletonError::ForbiddenXmlEntity),
            Ok(Event::GeneralRef(ref g)) => {
                if !crate::xml_parser::is_allowed_xml_general_ref(g.as_ref()) {
                    return Err(AbletonError::ForbiddenXmlEntity);
                }
            }
            Ok(Event::Start(ref e)) => {
                let qname = e.name();
                acc.handle_start(qname.as_ref(), e)?;
            }
            Ok(Event::Empty(ref e)) => {
                let qname = e.name();
                acc.handle_empty(qname.as_ref(), e)?;
            }
            Ok(Event::End(_)) => acc.handle_end(&mut read_asset),
            Err(quick_xml::Error::Io(ref io_err)) => {
                return Err(map_stream_io_error(io_err, limit_bytes));
            }
            Err(e) => return Err(AbletonError::MalformedXml(e.to_string())),
            _ => {}
        }
        buf.clear();
    }

    if !acc.saw_ableton_root {
        return Err(AbletonError::InvalidRootElement(
            "missing <Ableton> root in snapshot".to_owned(),
        ));
    }

    let snapshot_blake3 = reader.into_inner().into_inner().into_blake3_hex();
    Ok(SnapshotCounts {
        timestamp_utc,
        snapshot_blake3,
        midi_tracks_count: acc.midi_tracks,
        audio_tracks_count: acc.audio_tracks,
        return_tracks_count: acc.return_tracks,
        group_tracks_count: acc.group_tracks,
        has_master_or_main_track: acc.has_master_or_main,
        midi_note_events_count: acc.midi_notes,
        automation_envelopes_count: acc.automation_envelopes,
        observed_pointee_ids: acc.observed_pointee_ids,
        observed_plugin_uids: acc.observed_plugin_uids,
    })
}

fn handle_plugin_inner_tag(
    tag: &str,
    e: &BytesStart<'_>,
    active: Option<&mut BackupPluginCapture>,
) -> Result<(), AbletonError> {
    let Some(cap) = active else {
        return Ok(());
    };
    match (cap.kind, tag) {
        (BackupPluginSubkind::Vst2, "UniqueId") => {
            cap.vst2_uid = read_snapshot_attr(e, "Value")?.and_then(|s| s.parse::<i32>().ok());
        }
        (BackupPluginSubkind::Vst3, "Fields.0" | "Fields.1" | "Fields.2" | "Fields.3") => {
            let idx = usize::from(tag.as_bytes()[7] - b'0');
            if let Some(v) = read_snapshot_attr(e, "Value")?.and_then(|s| s.parse::<i32>().ok()) {
                cap.vst3_fields[idx] = Some(v);
            }
        }
        (BackupPluginSubkind::Au, "Manufacturer") => {
            if let Some(v) = read_snapshot_attr(e, "Value")? {
                cap.au_mfr = v;
            }
        }
        (BackupPluginSubkind::Au, "ComponentType") => {
            if let Some(v) = read_snapshot_attr(e, "Value")? {
                cap.au_type = v;
            }
        }
        (BackupPluginSubkind::Au, "ComponentSubType") => {
            if let Some(v) = read_snapshot_attr(e, "Value")? {
                cap.au_sub = v;
            }
        }
        (BackupPluginSubkind::M4l, "RelativePath") => {
            if let Some(v) = read_snapshot_attr(e, "Value")?
                && !v.trim().is_empty()
            {
                cap.m4l_rel_path = Some(v);
            }
        }
        (BackupPluginSubkind::M4l, "RelativePathElement") => {
            if let Some(dir) = read_snapshot_attr(e, "Dir")?
                && !dir.is_empty()
            {
                cap.m4l_path_parts.push(dir);
            }
        }
        (BackupPluginSubkind::M4l, "Name") => {
            if let Some(v) = read_snapshot_attr(e, "Value")?
                && !v.trim().is_empty()
            {
                cap.m4l_name = Some(v);
            }
        }
        _ => {}
    }
    Ok(())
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
    let (deltas, _) = compute_backup_chronology_with_plugins(backups, main_snapshot, |_| Ok(None))?;
    Ok(deltas)
}

/// Builds chronological differential snapshots and collects all plugin UIDs observed across `Backup/*.als`.
pub fn compute_backup_chronology_with_plugins<F>(
    backups: &[BackupFileInput],
    main_snapshot: SnapshotCounts,
    mut read_asset: F,
) -> Result<(Vec<BackupDeltaSnapshot>, BTreeSet<String>), AbletonError>
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, AbletonError>,
{
    let mut parsed_backups = Vec::with_capacity(backups.len() + 1);
    let mut all_backup_plugin_uids = BTreeSet::new();
    for (idx, item) in backups.iter().enumerate() {
        let ts = parse_ableton_backup_timestamp(&item.relative_path)
            .or(item.fallback_mtime_utc)
            .unwrap_or_else(|| i64::try_from(idx).unwrap_or(0));
        let counts = scan_snapshot_counts_with_assets(
            &item.bytes,
            ts,
            MAX_ALS_DECOMPRESSED_BYTES,
            &mut read_asset,
        )?;
        all_backup_plugin_uids.extend(counts.observed_plugin_uids.iter().cloned());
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

    Ok((deltas, all_backup_plugin_uids))
}
