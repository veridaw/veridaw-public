//! Anti-decoy active track routing resolution and canonical plugin signature extraction.

use crate::error::AbletonError;
use forensic_types::{
    ActivePluginSignature, AnonymizedTrackSummary, Blake3Hex, ClipTimeSpan, PluginFormat, TrackKind,
};
use std::collections::{HashMap, HashSet};

/// Raw device representation parsed from `<Devices>` on a track.
#[derive(Debug, Clone)]
pub enum RawPluginKind {
    Vst2 {
        unique_id: i32,
        buffer_raw: String,
    },
    Vst3 {
        fields: [i32; 4],
        preset_buffer_raw: String,
    },
    AudioUnit {
        manufacturer: String,
        component_type: String,
        component_sub_type: String,
    },
    AbletonNative {
        device_tag: String,
    },
    MaxForLive {
        amxd_rel_path: Option<String>,
    },
}

/// Raw device record with bypass flag (`On/Manual`).
#[derive(Debug, Clone)]
pub struct RawTrackDevice {
    pub is_on: bool,
    pub kind: RawPluginKind,
}

/// RAM-only local track diagnostic used for pre-audit musician guidance (never serialized into `ForensicDigest`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct LocalTrackDiagnostic {
    pub track_index: u32,
    pub track_name: String,
    pub kind: TrackKind,
    pub is_frozen: bool,
    pub speaker_enabled: bool,
    pub routed_to_main_bus: bool,
    pub midi_clip_count: u32,
    pub active_device_count: usize,
    pub has_external_plugin: bool,
}

/// Raw parsed track collected while streaming XML before routing/decoy filtering.
#[derive(Debug, Clone)]
pub struct RawTrackData {
    pub track_index: u32,
    pub xml_track_id: Option<u64>,
    pub track_group_id: Option<i64>,
    pub kind: TrackKind,
    pub local_name: Option<String>,
    pub is_frozen: bool,
    pub speaker_enabled: bool,
    pub volume_linear: f64,
    pub volume_automation_points: Vec<(f64, f64)>,
    pub audio_out_target: String,
    pub midi_in_target: String,
    pub midi_out_target: String,
    pub midi_clip_count: u32,
    pub active_clip_spans: Vec<ClipTimeSpan>,
    pub automation_envelope_count: u32,
    pub automation_point_count: u64,
    pub take_lane_count: u32,
    pub devices: Vec<RawTrackDevice>,
}

/// Returns true if an Ableton XML tag name represents a recognized native instrument/effect.
#[must_use]
pub fn is_known_ableton_native_device(tag: &str) -> bool {
    matches!(
        tag,
        "Operator"
            | "InstrumentVector"
            | "Drift"
            | "Meld"
            | "Roar"
            | "UltraAnalog"
            | "Tension"
            | "Collision"
            | "OriginalSimpler"
            | "MultiSampler"
            | "Arpeggiator"
            | "Chord"
            | "Scale"
            | "NoteLength"
            | "Pitch"
            | "Random"
            | "Velocity"
            | "MidiArpeggiator"
            | "MidiChord"
            | "MidiScale"
            | "MidiRandom"
            | "MidiVelocity"
            | "MidiNoteLength"
            | "MidiPitcher"
    )
}

/// Validates and normalizes a relative path inside project metadata (anti-traversal defense).
pub fn sanitize_relative_path(raw: &str) -> Result<String, AbletonError> {
    let normalized = raw.replace('\\', "/");
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return Err(AbletonError::PathTraversalAttempt(
            "empty relative path".to_owned(),
        ));
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || (trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
    {
        return Err(AbletonError::PathTraversalAttempt(raw.to_owned()));
    }
    let mut clean_parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\0') {
            return Err(AbletonError::PathTraversalAttempt(raw.to_owned()));
        }
        clean_parts.push(seg);
    }
    if clean_parts.is_empty() {
        return Err(AbletonError::PathTraversalAttempt(raw.to_owned()));
    }
    Ok(clean_parts.join("/"))
}

fn routes_to_main_bus(
    start_idx: usize,
    tracks: &[RawTrackData],
    id_to_index: &HashMap<u64, usize>,
) -> bool {
    let mut visited = HashSet::new();
    let mut cursor = Some(start_idx);

    while let Some(idx) = cursor {
        if !visited.insert(idx) {
            return false;
        }
        let tr = &tracks[idx];
        if !tr.speaker_enabled || tr.volume_linear <= 1e-6 {
            return false;
        }
        let target = tr.audio_out_target.as_str();
        if tr.kind == TrackKind::MasterOrMain
            || target.eq_ignore_ascii_case("AudioOut/Master")
            || target.eq_ignore_ascii_case("AudioOut/Main")
        {
            return true;
        }
        if target.eq_ignore_ascii_case("AudioOut/GroupTrack") {
            cursor = tr
                .track_group_id
                .and_then(|gid| u64::try_from(gid).ok())
                .and_then(|gid| id_to_index.get(&gid).copied());
            continue;
        }
        if let Some(rest) = target.strip_prefix("AudioOut/Track.")
            && let Ok(target_id) = rest.parse::<u64>()
        {
            cursor = id_to_index.get(&target_id).copied();
            continue;
        }
        return false;
    }
    false
}

fn parse_prefixed_track_id(target: &str, prefix: &str) -> Option<u64> {
    let rest = target.strip_prefix(prefix)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

/// Identifies muted/unrouted `MidiTrack` instances that feed MIDI into any active track.
#[must_use]
pub fn resolve_midi_feeder_flags(tracks: &[RawTrackData], active_flags: &[bool]) -> Vec<bool> {
    let mut id_to_index = HashMap::new();
    for (idx, tr) in tracks.iter().enumerate() {
        if let Some(id) = tr.xml_track_id {
            id_to_index.insert(id, idx);
        }
    }

    let mut feeder_flags = vec![false; tracks.len()];
    let mut changed = true;
    while changed {
        changed = false;
        for (idx, tr) in tracks.iter().enumerate() {
            if tr.kind != TrackKind::Midi
                || active_flags.get(idx).copied().unwrap_or(false)
                || feeder_flags[idx]
            {
                continue;
            }
            let out_feeds_target = parse_prefixed_track_id(&tr.midi_out_target, "MidiOut/Track.")
                .and_then(|tid| id_to_index.get(&tid).copied())
                .is_some_and(|tidx| {
                    active_flags.get(tidx).copied().unwrap_or(false) || feeder_flags[tidx]
                });
            let in_pulled_by_target = tr.xml_track_id.is_some_and(|my_id| {
                tracks.iter().enumerate().any(|(cidx, consumer)| {
                    (active_flags.get(cidx).copied().unwrap_or(false) || feeder_flags[cidx])
                        && parse_prefixed_track_id(&consumer.midi_in_target, "MidiIn/Track.")
                            == Some(my_id)
                })
            });
            if out_feeds_target || in_pulled_by_target {
                feeder_flags[idx] = true;
                changed = true;
            }
        }
    }
    feeder_flags
}

/// Evaluates track activity flags (anti-decoy filter) and resolves active group membership.
#[must_use]
pub fn evaluate_track_activity(tracks: &[RawTrackData]) -> Vec<bool> {
    let mut id_to_index = HashMap::new();
    for (idx, tr) in tracks.iter().enumerate() {
        if let Some(id) = tr.xml_track_id {
            id_to_index.insert(id, idx);
        }
    }

    let mut active_flags = vec![false; tracks.len()];
    let mut any_leaf_active = false;

    for (idx, tr) in tracks.iter().enumerate() {
        let routed = routes_to_main_bus(idx, tracks, &id_to_index);
        let audible = tr.speaker_enabled && tr.volume_linear > 1e-6 && routed;
        let is_leaf_active = match tr.kind {
            TrackKind::Midi | TrackKind::Audio => audible && !tr.active_clip_spans.is_empty(),
            TrackKind::Return | TrackKind::Group | TrackKind::MasterOrMain => false,
        };
        if is_leaf_active {
            active_flags[idx] = true;
            any_leaf_active = true;
        }
    }

    // Propagate activity upward to GroupTracks that contain at least one active child track.
    let mut changed = true;
    while changed {
        changed = false;
        for idx in 0..tracks.len() {
            if active_flags[idx]
                && let Some(gid) = tracks[idx].track_group_id
                && let Ok(gid_u64) = u64::try_from(gid)
                && let Some(&parent_idx) = id_to_index.get(&gid_u64)
                && tracks[parent_idx].kind == TrackKind::Group
                && tracks[parent_idx].speaker_enabled
                && tracks[parent_idx].volume_linear > 1e-6
                && routes_to_main_bus(parent_idx, tracks, &id_to_index)
                && !active_flags[parent_idx]
            {
                active_flags[parent_idx] = true;
                changed = true;
            }
        }
    }

    // Return & Master/Main tracks are active only if audible and at least one source track plays.
    for (idx, tr) in tracks.iter().enumerate() {
        if matches!(tr.kind, TrackKind::Return | TrackKind::MasterOrMain)
            && any_leaf_active
            && tr.speaker_enabled
            && tr.volume_linear > 1e-6
            && routes_to_main_bus(idx, tracks, &id_to_index)
        {
            active_flags[idx] = true;
        }
    }

    active_flags
}

/// Converts raw tracks into anonymized track summaries.
#[must_use]
pub fn build_track_summaries(
    tracks: &[RawTrackData],
    active_flags: &[bool],
) -> Vec<AnonymizedTrackSummary> {
    let mut id_to_index = HashMap::new();
    for (idx, tr) in tracks.iter().enumerate() {
        if let Some(id) = tr.xml_track_id {
            id_to_index.insert(id, idx);
        }
    }

    tracks
        .iter()
        .enumerate()
        .map(|(idx, tr)| {
            let routed = routes_to_main_bus(idx, tracks, &id_to_index);
            let is_active = active_flags.get(idx).copied().unwrap_or(false);
            AnonymizedTrackSummary {
                track_index: tr.track_index,
                kind: tr.kind,
                speaker_enabled: tr.speaker_enabled && is_active,
                volume_linear: tr.volume_linear,
                routed_to_main_bus: routed,
                non_empty_clip_count: u32::try_from(tr.active_clip_spans.len()).unwrap_or(u32::MAX),
                active_clip_spans: tr.active_clip_spans.clone(),
                automation_envelope_count: tr.automation_envelope_count,
                automation_point_count: tr.automation_point_count,
                has_take_lanes: tr.take_lane_count > 0,
                take_lane_count: tr.take_lane_count,
            }
        })
        .collect()
}

/// Builds RAM-only track diagnostics for local musician preflight guidance (never exported).
#[must_use]
pub fn build_local_track_diagnostics(tracks: &[RawTrackData]) -> Vec<LocalTrackDiagnostic> {
    let mut id_to_index = HashMap::new();
    for (idx, tr) in tracks.iter().enumerate() {
        if let Some(id) = tr.xml_track_id {
            id_to_index.insert(id, idx);
        }
    }

    tracks
        .iter()
        .enumerate()
        .map(|(idx, tr)| {
            let routed = routes_to_main_bus(idx, tracks, &id_to_index);
            let active_device_count = tr.devices.iter().filter(|d| d.is_on).count();
            let has_external_plugin = tr
                .devices
                .iter()
                .any(|d| d.is_on && !matches!(d.kind, RawPluginKind::AbletonNative { .. }));
            let fallback_name = match tr.kind {
                TrackKind::Midi => format!("MIDI Track {}", tr.track_index + 1),
                TrackKind::Audio => format!("Audio Track {}", tr.track_index + 1),
                TrackKind::Return => format!("Return {}", tr.track_index + 1),
                TrackKind::Group => format!("Group {}", tr.track_index + 1),
                TrackKind::MasterOrMain => "Master".to_owned(),
            };
            let track_name = tr
                .local_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or(fallback_name, ToOwned::to_owned);
            LocalTrackDiagnostic {
                track_index: tr.track_index,
                track_name,
                kind: tr.kind,
                is_frozen: tr.is_frozen,
                speaker_enabled: tr.speaker_enabled,
                routed_to_main_bus: routed,
                midi_clip_count: tr.midi_clip_count,
                active_device_count,
                has_external_plugin,
            }
        })
        .collect()
}

fn hash_buffer_payload(raw_buf: &str) -> Option<Blake3Hex> {
    let compact: String = raw_buf.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    let decoded = if compact.len() % 2 == 0 && compact.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(compact.to_ascii_lowercase()).unwrap_or_else(|_| compact.into_bytes())
    } else {
        compact.into_bytes()
    };
    Some(Blake3Hex::from_bytes(*blake3::hash(&decoded).as_bytes()))
}

pub(crate) fn format_au_component(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(val) = trimmed.parse::<i32>() {
        return format!("{:08x}", u32::from_ne_bytes(val.to_ne_bytes()));
    }
    if let Ok(val) = trimmed.parse::<u32>() {
        return format!("{val:08x}");
    }
    trimmed.to_ascii_lowercase()
}

pub(crate) fn resolve_max_for_live_uid<F>(
    amxd_rel_path: Option<&str>,
    read_asset: &mut F,
) -> Result<(String, Option<Blake3Hex>), AbletonError>
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, AbletonError>,
{
    let Some(rel) = amxd_rel_path else {
        return Ok(("m4l-amxd-ref:embedded".to_owned(), None));
    };
    if rel.contains('\0') {
        return Err(AbletonError::PathTraversalAttempt(rel.to_owned()));
    }
    let trimmed = rel.trim();
    if trimmed.is_empty() {
        return Ok(("m4l-amxd-ref:embedded".to_owned(), None));
    }
    match sanitize_relative_path(rel) {
        Ok(safe_rel) => {
            if let Some(bytes) = read_asset(&safe_rel)? {
                let hash = Blake3Hex::from_bytes(*blake3::hash(&bytes).as_bytes());
                Ok((format!("m4l-amxd:{}", hash.as_str()), Some(hash)))
            } else {
                let path_hash =
                    Blake3Hex::from_bytes(*blake3::hash(safe_rel.as_bytes()).as_bytes());
                Ok((format!("m4l-amxd-ref:{}", path_hash.as_str()), None))
            }
        }
        Err(AbletonError::PathTraversalAttempt(_))
            if trimmed.to_ascii_lowercase().ends_with(".amxd") =>
        {
            // Factory / User Library `.amxd` outside `project_root`:
            // hash normalized reference without reading outside project sandbox.
            let normalized = trimmed.replace('\\', "/");
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"VERIDAW-EXT-AMXD-V1\0");
            hasher.update(normalized.as_bytes());
            let path_hash = Blake3Hex::from_bytes(*hasher.finalize().as_bytes());
            Ok((format!("m4l-amxd-ext:{}", path_hash.as_str()), None))
        }
        Err(err) => Err(err),
    }
}

fn canonicalize_device<F>(
    kind: &RawPluginKind,
    track_index: u32,
    device_slot_index: u32,
    read_asset: &mut F,
) -> Result<ActivePluginSignature, AbletonError>
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, AbletonError>,
{
    match kind {
        RawPluginKind::Vst2 {
            unique_id,
            buffer_raw,
        } => {
            let uid_u32 = u32::from_ne_bytes(unique_id.to_ne_bytes());
            Ok(ActivePluginSignature {
                format: PluginFormat::Vst2,
                canonical_uid: format!("vst2:{uid_u32:08x}"),
                state_buffer_blake3: hash_buffer_payload(buffer_raw),
                track_index,
                device_slot_index,
            })
        }
        RawPluginKind::Vst3 {
            fields,
            preset_buffer_raw,
        } => {
            let f0 = u32::from_ne_bytes(fields[0].to_ne_bytes());
            let f1 = u32::from_ne_bytes(fields[1].to_ne_bytes());
            let f2 = u32::from_ne_bytes(fields[2].to_ne_bytes());
            let f3 = u32::from_ne_bytes(fields[3].to_ne_bytes());
            Ok(ActivePluginSignature {
                format: PluginFormat::Vst3,
                canonical_uid: format!("vst3:{f0:08x}-{f1:08x}-{f2:08x}-{f3:08x}"),
                state_buffer_blake3: hash_buffer_payload(preset_buffer_raw),
                track_index,
                device_slot_index,
            })
        }
        RawPluginKind::AudioUnit {
            manufacturer,
            component_type,
            component_sub_type,
        } => Ok(ActivePluginSignature {
            format: PluginFormat::AudioUnit,
            canonical_uid: format!(
                "au:{}:{}:{}",
                format_au_component(manufacturer),
                format_au_component(component_type),
                format_au_component(component_sub_type)
            ),
            state_buffer_blake3: None,
            track_index,
            device_slot_index,
        }),
        RawPluginKind::AbletonNative { device_tag } => Ok(ActivePluginSignature {
            format: PluginFormat::AbletonNative,
            canonical_uid: format!("ableton-native:{device_tag}"),
            state_buffer_blake3: None,
            track_index,
            device_slot_index,
        }),
        RawPluginKind::MaxForLive { amxd_rel_path } => {
            let (canonical_uid, state_hash) =
                resolve_max_for_live_uid(amxd_rel_path.as_deref(), read_asset)?;
            Ok(ActivePluginSignature {
                format: PluginFormat::MaxForLive,
                canonical_uid,
                state_buffer_blake3: state_hash,
                track_index,
                device_slot_index,
            })
        }
    }
}

/// Extracts canonical active plugin signatures using the anti-decoy `active_flags` filter.
pub fn extract_active_plugins<F>(
    tracks: &[RawTrackData],
    active_flags: &[bool],
    mut read_asset: F,
) -> Result<Vec<ActivePluginSignature>, AbletonError>
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, AbletonError>,
{
    let mut out = Vec::new();
    for (idx, tr) in tracks.iter().enumerate() {
        if !active_flags.get(idx).copied().unwrap_or(false) {
            continue;
        }
        let mut slot: u32 = 0;
        for dev in &tr.devices {
            if !dev.is_on {
                continue;
            }
            out.push(canonicalize_device(
                &dev.kind,
                tr.track_index,
                slot,
                &mut read_asset,
            )?);
            slot = slot.saturating_add(1);
        }
    }
    Ok(out)
}

/// Extracts active plugins (including MIDI feeder tracks) and non-native UIDs on muted/auxiliary MIDI tracks.
pub fn extract_plugins_with_midi_aux<F>(
    tracks: &[RawTrackData],
    active_flags: &[bool],
    mut read_asset: F,
) -> Result<(Vec<ActivePluginSignature>, Vec<String>), AbletonError>
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, AbletonError>,
{
    let midi_feeder_flags = resolve_midi_feeder_flags(tracks, active_flags);
    let mut active_out = Vec::new();
    let mut aux_uids = std::collections::BTreeSet::new();

    for (idx, tr) in tracks.iter().enumerate() {
        let is_active_or_feeder = active_flags.get(idx).copied().unwrap_or(false)
            || midi_feeder_flags.get(idx).copied().unwrap_or(false);
        let mut slot: u32 = 0;
        for dev in &tr.devices {
            if is_active_or_feeder && dev.is_on {
                active_out.push(canonicalize_device(
                    &dev.kind,
                    tr.track_index,
                    slot,
                    &mut read_asset,
                )?);
                slot = slot.saturating_add(1);
            } else if tr.kind == TrackKind::Midi
                && !matches!(dev.kind, RawPluginKind::AbletonNative { .. })
            {
                let sig = canonicalize_device(&dev.kind, tr.track_index, 0, &mut read_asset)?;
                aux_uids.insert(sig.canonical_uid);
            }
        }
    }

    Ok((active_out, aux_uids.into_iter().collect()))
}
