//! Constant-memory streaming XML parser for Ableton Live 10, 11, and 12 `.als` files.
//!
//! Enforces strict `OWASP XXE` rejection (`DOCTYPE` / custom entities) and bounded
//! `RFC 1952` decompression in a single streaming pass without building an XML DOM.

use crate::backup_diff::SnapshotCounts;
use crate::error::AbletonError;
use crate::gzip_guard::{map_stream_io_error, open_bounded_als_stream};
use crate::midi_biometrics::ParsedMidiNote;
use crate::plugin_extract::{
    RawPluginKind, RawTrackData, RawTrackDevice, is_known_ableton_native_device,
};
use crate::sample_extract::RawAudioClipSample;
use crate::topology::TopologyTracker;
use forensic_types::{
    ClipTimeSpan, HostVersionInfo, TempoAutomationMap, TempoPoint, TopologyIntegrityReport,
    TrackKind, WarpMarkerPoint,
};
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MAX_XML_DEPTH: usize = 256;
const MAX_SNAPSHOT_POINTEE_IDS: usize = 100_000;

/// Complete single-pass streaming result before routing/anti-decoy resolution.
#[derive(Debug)]
pub struct ParsedAlsDocument {
    pub host_metadata: HostVersionInfo,
    pub topology: TopologyIntegrityReport,
    pub main_snapshot: SnapshotCounts,
    pub tracks: Vec<RawTrackData>,
    pub pending_notes: Vec<ParsedMidiNote>,
    pub pending_mpe_by_track: BTreeMap<u32, u64>,
    pub raw_audio_clips: Vec<RawAudioClipSample>,
    pub tempo_automation: TempoAutomationMap,
    pub master_volume_linear: f64,
    pub master_volume_automation: Vec<(f64, f64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceFlavor {
    Rack,
    Native,
    Plugin,
    MaxForLive,
}

#[derive(Debug, Clone)]
struct DeviceFrame {
    flavor: DeviceFlavor,
    tag_name: String,
    depth: usize,
    is_on: bool,
    plugin_subtype: Option<PluginSubtype>,
    vst2_uid: Option<i32>,
    vst3_fields: [Option<i32>; 4],
    au_mfr: String,
    au_type: String,
    au_sub: String,
    buffer_text: String,
    m4l_rel_path: Option<String>,
    m4l_path_parts: Vec<String>,
    m4l_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PluginSubtype {
    Vst2,
    Vst3,
    Au,
}

#[derive(Debug, Clone)]
struct TrackFrame {
    track_index: u32,
    xml_track_id: Option<u64>,
    track_group_id: Option<i64>,
    kind: TrackKind,
    user_name: Option<String>,
    effective_name: Option<String>,
    is_frozen: bool,
    speaker_enabled: bool,
    volume_linear: f64,
    volume_target_id: Option<u64>,
    speaker_target_id: Option<u64>,
    audio_out_target: String,
    midi_in_target: String,
    midi_out_target: String,
    midi_clip_count: u32,
    active_clip_spans: Vec<ClipTimeSpan>,
    automation_envelope_count: u32,
    automation_point_count: u64,
    take_lane_count: u32,
    devices: Vec<RawTrackDevice>,
}

#[derive(Debug, Clone)]
struct MidiClipFrame {
    track_index: u32,
    in_session_slot: bool,
    start_beat: f64,
    end_beat: f64,
    loop_start_beat: f64,
    loop_end_beat: f64,
    loop_on: bool,
    start_relative_beat: f64,
    disabled: bool,
    current_midi_key: u8,
    notes: Vec<ParsedMidiNote>,
    mpe_count: u64,
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
struct AudioClipFrame {
    track_index: u32,
    in_session_slot: bool,
    in_freeze_sequencer: bool,
    start_beat: f64,
    end_beat: f64,
    sample_volume: f64,
    is_warped: bool,
    loop_start_beat: f64,
    loop_end_beat: f64,
    loop_on: bool,
    start_relative_beat: f64,
    disabled: bool,
    relative_path_attr: Option<String>,
    external_abs_path: Option<String>,
    path_elements: Vec<String>,
    file_name: Option<String>,
    original_file_size: Option<u64>,
    original_crc: Option<u32>,
    last_mod_date_unix: Option<i64>,
    default_duration_samples: Option<f64>,
    default_sample_rate: Option<f64>,
    warp_markers: Vec<WarpMarkerPoint>,
    in_take_lane: bool,
}

#[derive(Debug, Clone)]
struct EnvelopeFrame {
    target_pointee_id: Option<u64>,
    points: Vec<TempoPoint>,
    bool_points: Vec<(f64, bool)>,
    point_count: u64,
}

#[derive(Debug, Default)]
struct ParserState {
    tag_stack: Vec<String>,
    host_metadata: Option<HostVersionInfo>,
    topology: TopologyTracker,
    tracks: Vec<RawTrackData>,
    track_volume_target_ids: Vec<Option<u64>>,
    track_speaker_target_ids: Vec<Option<u64>>,
    active_track: Option<TrackFrame>,
    devices_depth_stack: Vec<usize>,
    device_stack: Vec<DeviceFrame>,
    midi_clip: Option<MidiClipFrame>,
    audio_clip: Option<AudioClipFrame>,
    envelope: Option<EnvelopeFrame>,
    master_tempo_target_id: Option<u64>,
    master_volume_target_id: Option<u64>,
    master_volume_linear: f64,
    master_initial_bpm: f64,
    envelopes_by_target: HashMap<u64, Vec<TempoPoint>>,
    bool_envelopes_by_target: HashMap<u64, Vec<(f64, bool)>>,
    pending_notes: Vec<ParsedMidiNote>,
    pending_mpe_by_track: BTreeMap<u32, u64>,
    raw_audio_clips: Vec<RawAudioClipSample>,
    midi_tracks_count: u32,
    audio_tracks_count: u32,
    return_tracks_count: u32,
    group_tracks_count: u32,
    has_master_or_main_track: bool,
    midi_note_events_count: u64,
    automation_envelopes_count: u64,
    capturing_buffer_text: bool,
    observed_pointee_ref_ids: BTreeSet<u64>,
}

/// Validates predefined XML character/entity references while rejecting custom/XXE entities.
#[must_use]
pub fn is_allowed_xml_general_ref(name: &str) -> bool {
    matches!(name, "amp" | "lt" | "gt" | "quot" | "apos")
        || (name.starts_with('#') && name.len() >= 2)
}

impl ParserState {
    fn new() -> Self {
        Self {
            master_volume_linear: 1.0,
            master_initial_bpm: 120.0,
            ..Self::default()
        }
    }

    fn parent_tag(&self) -> Option<&str> {
        let len = self.tag_stack.len();
        if len >= 2 {
            self.tag_stack.get(len - 2).map(String::as_str)
        } else {
            None
        }
    }

    fn has_ancestor(&self, tag: &str) -> bool {
        self.tag_stack.iter().any(|t| t == tag)
    }

    fn at_mixer_direct(&self) -> bool {
        self.device_stack.is_empty() && self.has_ancestor("Mixer")
    }

    fn at_mixer_param_direct(&self, param_tag: &str) -> bool {
        let len = self.tag_stack.len();
        self.device_stack.is_empty()
            && self.parent_tag() == Some(param_tag)
            && len >= 3
            && self.tag_stack[len - 3] == "Mixer"
    }

    fn at_devices_direct(&self) -> bool {
        self.devices_depth_stack
            .last()
            .is_some_and(|&d| self.tag_stack.len() == d + 1)
    }
}

fn read_attr_string(e: &BytesStart<'_>, key: &str) -> Result<Option<String>, AbletonError> {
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

fn read_attr_value(e: &BytesStart<'_>) -> Result<Option<String>, AbletonError> {
    read_attr_string(e, "Value")
}

fn parse_leading_u32(s: &str) -> Option<u32> {
    let digits: String = s.trim().chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

fn parse_live_major_minor(creator: &str, major_attr: u32, minor_attr: &str) -> (u32, u32) {
    if matches!(major_attr, 10..=12) {
        let minor = parse_leading_u32(minor_attr).unwrap_or(0);
        return (major_attr, minor);
    }
    // Ableton Live `.als` files often set `MajorVersion="5"` (schema) and `MinorVersion="12.1_..."`.
    let mut parts = minor_attr.split('.');
    if let Some(maj) = parts.next().and_then(parse_leading_u32) {
        let min = parts.next().and_then(parse_leading_u32).unwrap_or(0);
        if matches!(maj, 10..=12) {
            return (maj, min);
        }
    }
    if let Some(after_live) = creator.split("Live ").nth(1) {
        let mut cparts = after_live.split('.');
        if let Some(maj) = cparts.next().and_then(parse_leading_u32) {
            let min = cparts.next().and_then(parse_leading_u32).unwrap_or(0);
            return (maj, min);
        }
    }
    (major_attr, parse_leading_u32(minor_attr).unwrap_or(0))
}

fn handle_ableton_root(state: &mut ParserState, e: &BytesStart<'_>) -> Result<(), AbletonError> {
    let creator = read_attr_string(e, "Creator")?.unwrap_or_default();
    let major_raw = read_attr_string(e, "MajorVersion")?
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| AbletonError::InvalidRootElement("missing MajorVersion".to_owned()))?;
    let minor_raw = read_attr_string(e, "MinorVersion")?.unwrap_or_default();
    let schema_change_count = read_attr_string(e, "SchemaChangeCount")?
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    let (live_major, live_minor) = parse_live_major_minor(&creator, major_raw, &minor_raw);
    if !matches!(live_major, 10..=12) {
        return Err(AbletonError::UnsupportedHostVersion {
            creator,
            major_version: live_major,
        });
    }

    state.host_metadata = Some(HostVersionInfo {
        creator,
        major_version: live_major,
        minor_version: live_minor,
        schema_change_count,
    });
    Ok(())
}

fn handle_topology_tag(
    state: &mut ParserState,
    tag: &str,
    e: &BytesStart<'_>,
) -> Result<(), AbletonError> {
    match tag {
        "NextPointeeId" => {
            if let Some(val) = read_attr_value(e)?.and_then(|s| s.parse::<u64>().ok()) {
                state.topology.record_next_pointee_id(val);
            }
        }
        "Pointee" => {
            if let Some(id) = read_attr_string(e, "Id")?.and_then(|s| s.parse::<u64>().ok()) {
                state.topology.record_pointee_id(id);
            }
        }
        "AutomationTarget" => {
            if let Some(id) = read_attr_string(e, "Id")?.and_then(|s| s.parse::<u64>().ok()) {
                state.topology.record_automation_target_id(id);
                let is_direct_volume = state.at_mixer_param_direct("Volume");
                let is_direct_speaker = state.at_mixer_param_direct("Speaker");
                let is_master_tempo = state
                    .active_track
                    .as_ref()
                    .is_some_and(|t| t.kind == TrackKind::MasterOrMain)
                    && state.has_ancestor("Tempo");
                let mut is_master_volume = false;
                if let Some(tr) = state.active_track.as_mut() {
                    if is_direct_volume {
                        tr.volume_target_id = Some(id);
                        if tr.kind == TrackKind::MasterOrMain {
                            is_master_volume = true;
                        }
                    }
                    if is_direct_speaker {
                        tr.speaker_target_id = Some(id);
                    }
                }
                if is_master_tempo {
                    state.master_tempo_target_id = Some(id);
                }
                if is_master_volume {
                    state.master_volume_target_id = Some(id);
                }
            }
        }
        "ModulationTarget" => {
            if let Some(id) = read_attr_string(e, "Id")?.and_then(|s| s.parse::<u64>().ok()) {
                state.topology.record_modulation_target_id(id);
            }
        }
        _ => {}
    }
    Ok(())
}

fn try_open_track(
    state: &mut ParserState,
    tag: &str,
    e: &BytesStart<'_>,
) -> Result<bool, AbletonError> {
    let kind = match tag {
        "MidiTrack" => {
            state.midi_tracks_count = state.midi_tracks_count.saturating_add(1);
            TrackKind::Midi
        }
        "AudioTrack" => {
            state.audio_tracks_count = state.audio_tracks_count.saturating_add(1);
            TrackKind::Audio
        }
        "ReturnTrack" => {
            state.return_tracks_count = state.return_tracks_count.saturating_add(1);
            TrackKind::Return
        }
        "GroupTrack" => {
            state.group_tracks_count = state.group_tracks_count.saturating_add(1);
            TrackKind::Group
        }
        "MasterTrack" | "MainTrack" => {
            state.has_master_or_main_track = true;
            TrackKind::MasterOrMain
        }
        _ => return Ok(false),
    };

    let xml_track_id = read_attr_string(e, "Id")?.and_then(|s| s.parse::<u64>().ok());
    let track_index = u32::try_from(state.tracks.len()).unwrap_or(u32::MAX);
    state.active_track = Some(TrackFrame {
        track_index,
        xml_track_id,
        track_group_id: None,
        kind,
        user_name: None,
        effective_name: None,
        is_frozen: false,
        speaker_enabled: true,
        volume_linear: 1.0,
        volume_target_id: None,
        speaker_target_id: None,
        audio_out_target: if kind == TrackKind::MasterOrMain {
            "AudioOut/Main".to_owned()
        } else {
            "AudioOut/Master".to_owned()
        },
        midi_in_target: String::new(),
        midi_out_target: String::new(),
        midi_clip_count: 0,
        active_clip_spans: Vec::new(),
        automation_envelope_count: 0,
        automation_point_count: 0,
        take_lane_count: 0,
        devices: Vec::new(),
    });
    Ok(true)
}

fn try_open_device(state: &mut ParserState, tag: &str) -> bool {
    if !state.at_devices_direct() || state.active_track.is_none() {
        return false;
    }
    let flavor = match tag {
        "AudioEffectGroupDevice" | "InstrumentGroupDevice" | "MidiEffectGroupDevice" => {
            DeviceFlavor::Rack
        }
        "PluginDevice" => DeviceFlavor::Plugin,
        "MxDeviceInstrument" | "MxDeviceAudioEffect" | "MxDeviceMidiEffect" => {
            DeviceFlavor::MaxForLive
        }
        other if is_known_ableton_native_device(other) => DeviceFlavor::Native,
        _ => return false,
    };

    let parent_on = state.device_stack.last().is_none_or(|d| d.is_on);
    state.device_stack.push(DeviceFrame {
        flavor,
        tag_name: tag.to_owned(),
        depth: state.tag_stack.len(),
        is_on: parent_on,
        plugin_subtype: None,
        vst2_uid: None,
        vst3_fields: [None; 4],
        au_mfr: String::new(),
        au_type: String::new(),
        au_sub: String::new(),
        buffer_text: String::new(),
        m4l_rel_path: None,
        m4l_path_parts: Vec::new(),
        m4l_name: None,
    });
    true
}

fn handle_device_inner_tag(
    state: &mut ParserState,
    tag: &str,
    e: &BytesStart<'_>,
) -> Result<(), AbletonError> {
    let parent = state.parent_tag().unwrap_or("").to_owned();
    let Some(dev) = state.device_stack.last_mut() else {
        return Ok(());
    };
    match tag {
        "Manual" if parent == "On" => {
            if let Some(v) = read_attr_value(e)? {
                dev.is_on = dev.is_on && v.eq_ignore_ascii_case("true");
            }
        }
        "VstPluginInfo" => dev.plugin_subtype = Some(PluginSubtype::Vst2),
        "Vst3PluginInfo" => dev.plugin_subtype = Some(PluginSubtype::Vst3),
        "AuPluginInfo" => dev.plugin_subtype = Some(PluginSubtype::Au),
        "UniqueId" if dev.plugin_subtype == Some(PluginSubtype::Vst2) => {
            dev.vst2_uid = read_attr_value(e)?.and_then(|s| s.parse::<i32>().ok());
        }
        "Fields.0" | "Fields.1" | "Fields.2" | "Fields.3"
            if dev.plugin_subtype == Some(PluginSubtype::Vst3) =>
        {
            let idx = usize::from(tag.as_bytes()[7] - b'0');
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<i32>().ok()) {
                dev.vst3_fields[idx] = Some(v);
            }
        }
        "Manufacturer" if dev.plugin_subtype == Some(PluginSubtype::Au) => {
            if let Some(v) = read_attr_value(e)? {
                dev.au_mfr = v;
            }
        }
        "ComponentType" if dev.plugin_subtype == Some(PluginSubtype::Au) => {
            if let Some(v) = read_attr_value(e)? {
                dev.au_type = v;
            }
        }
        "ComponentSubType" if dev.plugin_subtype == Some(PluginSubtype::Au) => {
            if let Some(v) = read_attr_value(e)? {
                dev.au_sub = v;
            }
        }
        "Buffer" => {
            state.capturing_buffer_text = true;
        }
        "RelativePath" if dev.flavor == DeviceFlavor::MaxForLive => {
            if let Some(v) = read_attr_value(e)?
                && !v.trim().is_empty()
            {
                dev.m4l_rel_path = Some(v);
            }
        }
        "RelativePathElement" if dev.flavor == DeviceFlavor::MaxForLive => {
            if let Some(dir) = read_attr_string(e, "Dir")?
                && !dir.is_empty()
            {
                dev.m4l_path_parts.push(dir);
            }
        }
        "Name" if dev.flavor == DeviceFlavor::MaxForLive => {
            if let Some(v) = read_attr_value(e)?
                && !v.trim().is_empty()
            {
                dev.m4l_name = Some(v);
            }
        }
        _ => {}
    }
    Ok(())
}

fn handle_midi_clip_tag(
    state: &mut ParserState,
    tag: &str,
    e: &BytesStart<'_>,
) -> Result<(), AbletonError> {
    let Some(clip) = state.midi_clip.as_mut() else {
        return Ok(());
    };
    let track_vol = state.active_track.as_ref().map_or(1.0, |t| t.volume_linear);

    match tag {
        "CurrentStart" => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok()) {
                clip.start_beat = v;
            }
        }
        "CurrentEnd" => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok()) {
                clip.end_beat = v;
            }
        }
        "LoopStart" => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok()) {
                clip.loop_start_beat = v;
            }
        }
        "LoopEnd" => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok()) {
                clip.loop_end_beat = v;
            }
        }
        "LoopOn" => {
            if let Some(v) = read_attr_value(e)? {
                clip.loop_on = v.eq_ignore_ascii_case("true");
            }
        }
        "StartRelative" => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok()) {
                clip.start_relative_beat = v;
            }
        }
        "Disabled" => {
            if let Some(v) = read_attr_value(e)? {
                clip.disabled = v.eq_ignore_ascii_case("true");
            }
        }
        "MidiKey" => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<u8>().ok()) {
                clip.current_midi_key = v;
            }
        }
        "MidiNoteEvent" => {
            state.midi_note_events_count = state.midi_note_events_count.saturating_add(1);
            let time = read_attr_string(e, "Time")?
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            let duration = read_attr_string(e, "Duration")?
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.25);
            let velocity = read_attr_string(e, "Velocity")?
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(100.0);
            let off_velocity = read_attr_string(e, "OffVelocity")?
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(64.0);
            let velocity_deviation = read_attr_string(e, "VelocityDeviation")?
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            let is_enabled =
                read_attr_string(e, "IsEnabled")?.is_none_or(|s| !s.eq_ignore_ascii_case("false"));

            clip.notes.push(ParsedMidiNote {
                track_index: clip.track_index,
                track_volume_linear: track_vol,
                clip_start_beat: clip.start_beat,
                clip_end_beat: clip.end_beat,
                loop_start_beat: clip.loop_start_beat,
                loop_end_beat: clip.loop_end_beat,
                loop_on: clip.loop_on,
                start_relative_beat: clip.start_relative_beat,
                note_time_beat: time,
                duration_beats: duration,
                midi_note: clip.current_midi_key,
                velocity,
                off_velocity,
                velocity_deviation,
                is_enabled,
            });
        }
        "PerNoteEvent" => {
            clip.mpe_count = clip.mpe_count.saturating_add(1);
        }
        _ => {}
    }
    Ok(())
}

fn handle_audio_clip_sample_meta_tag(
    clip: &mut AudioClipFrame,
    tag: &str,
    e: &BytesStart<'_>,
    has_fileref: bool,
) -> Result<(), AbletonError> {
    match tag {
        "RelativePath" => {
            if let Some(v) = read_attr_value(e)?
                && !v.trim().is_empty()
            {
                clip.relative_path_attr = Some(v);
            }
        }
        "Path" if has_fileref => {
            if let Some(v) = read_attr_value(e)?
                && !v.trim().is_empty()
            {
                clip.external_abs_path = Some(v);
            }
        }
        "RelativePathElement" => {
            if let Some(dir) = read_attr_string(e, "Dir")?
                && !dir.is_empty()
            {
                clip.path_elements.push(dir);
            }
        }
        "Name" if has_fileref => {
            if let Some(v) = read_attr_value(e)?
                && !v.trim().is_empty()
            {
                clip.file_name = Some(v);
            }
        }
        "OriginalFileSize" => {
            clip.original_file_size = read_attr_value(e)?.and_then(|s| s.parse::<u64>().ok());
        }
        "OriginalCrc" => {
            clip.original_crc = read_attr_value(e)?.and_then(|s| s.parse::<u32>().ok());
        }
        "LastModDate" => {
            clip.last_mod_date_unix = read_attr_value(e)?.and_then(|s| s.parse::<i64>().ok());
        }
        "DefaultDuration" => {
            clip.default_duration_samples = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok());
        }
        "DefaultSampleRate" => {
            clip.default_sample_rate = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok());
        }
        "WarpMarker" => {
            if let (Some(sec), Some(beat)) = (
                read_attr_string(e, "SecTime")?.and_then(|s| s.parse::<f64>().ok()),
                read_attr_string(e, "BeatTime")?.and_then(|s| s.parse::<f64>().ok()),
            ) {
                clip.warp_markers.push(WarpMarkerPoint {
                    beat_time: beat,
                    sec_time: sec,
                });
            }
        }
        _ => {}
    }
    Ok(())
}

fn handle_audio_clip_tag(
    state: &mut ParserState,
    tag: &str,
    e: &BytesStart<'_>,
) -> Result<(), AbletonError> {
    let has_fileref = state.has_ancestor("FileRef");
    let Some(clip) = state.audio_clip.as_mut() else {
        return Ok(());
    };
    match tag {
        "CurrentStart" => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok()) {
                clip.start_beat = v;
            }
        }
        "CurrentEnd" => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok()) {
                clip.end_beat = v;
            }
        }
        "LoopStart" => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok()) {
                clip.loop_start_beat = v;
            }
        }
        "LoopEnd" => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok()) {
                clip.loop_end_beat = v;
            }
        }
        "LoopOn" => {
            if let Some(v) = read_attr_value(e)? {
                clip.loop_on = v.eq_ignore_ascii_case("true");
            }
        }
        "StartRelative" => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok()) {
                clip.start_relative_beat = v;
            }
        }
        "IsWarped" => {
            if let Some(v) = read_attr_value(e)? {
                clip.is_warped = v.eq_ignore_ascii_case("true");
            }
        }
        "SampleVolume" => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok())
                && v.is_finite()
                && v >= 0.0
            {
                clip.sample_volume = v;
            }
        }
        "Disabled" => {
            if let Some(v) = read_attr_value(e)? {
                clip.disabled = v.eq_ignore_ascii_case("true");
            }
        }
        other => handle_audio_clip_sample_meta_tag(clip, other, e, has_fileref)?,
    }
    Ok(())
}

fn open_track_clip(
    state: &mut ParserState,
    tag: &str,
    track_index: u32,
    e: &BytesStart<'_>,
    in_session_slot: bool,
    in_freeze_sequencer: bool,
    in_take_lanes: bool,
) -> Result<(), AbletonError> {
    let start = read_attr_string(e, "Time")?
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    if tag == "MidiClip" {
        state.midi_clip = Some(MidiClipFrame {
            track_index,
            in_session_slot,
            start_beat: start,
            end_beat: start,
            loop_start_beat: 0.0,
            loop_end_beat: 0.0,
            loop_on: false,
            start_relative_beat: 0.0,
            disabled: false,
            current_midi_key: 60,
            notes: Vec::new(),
            mpe_count: 0,
        });
    } else {
        state.audio_clip = Some(AudioClipFrame {
            track_index,
            in_session_slot,
            in_freeze_sequencer,
            start_beat: start,
            end_beat: start,
            sample_volume: 1.0,
            is_warped: true,
            loop_start_beat: 0.0,
            loop_end_beat: 0.0,
            loop_on: false,
            start_relative_beat: 0.0,
            disabled: false,
            relative_path_attr: None,
            external_abs_path: None,
            path_elements: Vec::new(),
            file_name: None,
            original_file_size: None,
            original_crc: None,
            last_mod_date_unix: None,
            default_duration_samples: None,
            default_sample_rate: None,
            warp_markers: Vec::new(),
            in_take_lane: in_take_lanes,
        });
    }
    Ok(())
}

fn is_direct_track_name_element(state: &ParserState, parent: &str) -> bool {
    state.device_stack.is_empty()
        && state.midi_clip.is_none()
        && state.audio_clip.is_none()
        && state.envelope.is_none()
        && parent == "Name"
        && state.tag_stack.len() >= 3
        && matches!(
            state.tag_stack[state.tag_stack.len() - 3].as_str(),
            "MidiTrack" | "AudioTrack" | "ReturnTrack" | "GroupTrack" | "MasterTrack" | "MainTrack"
        )
}

fn try_handle_track_name_tag(
    state: &mut ParserState,
    tag: &str,
    parent: &str,
    e: &BytesStart<'_>,
) -> Result<bool, AbletonError> {
    if !is_direct_track_name_element(state, parent) {
        return Ok(false);
    }
    let Some(tr) = state.active_track.as_mut() else {
        return Ok(false);
    };
    match tag {
        "UserName" => {
            if let Some(v) = read_attr_value(e)?
                && !v.trim().is_empty()
            {
                tr.user_name = Some(v.trim().to_owned());
            }
            Ok(true)
        }
        "EffectiveName" => {
            if let Some(v) = read_attr_value(e)?
                && !v.trim().is_empty()
            {
                tr.effective_name = Some(v.trim().to_owned());
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn handle_track_inner_tag(
    state: &mut ParserState,
    tag: &str,
    e: &BytesStart<'_>,
) -> Result<(), AbletonError> {
    let parent = state.parent_tag().unwrap_or("").to_owned();
    if try_handle_track_name_tag(state, tag, &parent, e)? {
        return Ok(());
    }
    let in_take_lanes = state.has_ancestor("TakeLanes");
    let in_session_slot = state.has_ancestor("ClipSlotList");
    let in_freeze_sequencer = state.has_ancestor("FreezeSequencer");
    let at_mixer = state.at_mixer_direct();
    let is_direct_mixer_volume = state.at_mixer_param_direct("Volume");

    let Some(tr) = state.active_track.as_mut() else {
        return Ok(());
    };
    let track_index = tr.track_index;
    let mut new_master_vol: Option<f64> = None;
    match tag {
        "TrackGroupId" => {
            tr.track_group_id = read_attr_value(e)?.and_then(|s| s.parse::<i64>().ok());
        }
        "Freeze"
            if matches!(
                parent.as_str(),
                "MidiTrack"
                    | "AudioTrack"
                    | "GroupTrack"
                    | "ReturnTrack"
                    | "MasterTrack"
                    | "MainTrack"
            ) =>
        {
            if let Some(v) = read_attr_value(e)? {
                tr.is_frozen = v.eq_ignore_ascii_case("true");
            }
        }
        "TakeLane" if in_take_lanes => {
            tr.take_lane_count = tr.take_lane_count.saturating_add(1);
        }
        "Manual" if parent == "Speaker" && at_mixer => {
            if let Some(v) = read_attr_value(e)? {
                tr.speaker_enabled = v.eq_ignore_ascii_case("true");
            }
        }
        "Manual" if is_direct_mixer_volume => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok()) {
                tr.volume_linear = v;
                if tr.kind == TrackKind::MasterOrMain && v.is_finite() && v >= 0.0 {
                    new_master_vol = Some(v);
                }
            }
        }
        "Manual" if parent == "Tempo" && tr.kind == TrackKind::MasterOrMain && at_mixer => {
            if let Some(v) = read_attr_value(e)?.and_then(|s| s.parse::<f64>().ok())
                && v > 0.0
            {
                state.master_initial_bpm = v;
            }
        }
        "Target" if parent == "AudioOutputRouting" => {
            if let Some(v) = read_attr_value(e)? {
                tr.audio_out_target = v;
            }
        }
        "Target" if parent == "MidiInputRouting" => {
            if let Some(v) = read_attr_value(e)? {
                tr.midi_in_target = v;
            }
        }
        "Target" if parent == "MidiOutputRouting" => {
            if let Some(v) = read_attr_value(e)? {
                tr.midi_out_target = v;
            }
        }
        "MidiClip" | "AudioClip" => {
            open_track_clip(
                state,
                tag,
                track_index,
                e,
                in_session_slot,
                in_freeze_sequencer,
                in_take_lanes,
            )?;
        }
        "AutomationEnvelope" => {
            state.automation_envelopes_count = state.automation_envelopes_count.saturating_add(1);
            tr.automation_envelope_count = tr.automation_envelope_count.saturating_add(1);
            state.envelope = Some(EnvelopeFrame {
                target_pointee_id: None,
                points: Vec::new(),
                bool_points: Vec::new(),
                point_count: 0,
            });
        }
        _ => {}
    }
    if let Some(mv) = new_master_vol {
        state.master_volume_linear = mv;
    }
    Ok(())
}

fn handle_start_tag(
    state: &mut ParserState,
    tag: &str,
    e: &BytesStart<'_>,
) -> Result<(), AbletonError> {
    if state.tag_stack.len() > MAX_XML_DEPTH {
        return Err(AbletonError::MalformedXml(
            "XML nesting depth exceeded safety bound".to_owned(),
        ));
    }

    if tag == "Ableton" && state.tag_stack.len() == 1 {
        handle_ableton_root(state, e)?;
        return Ok(());
    }
    handle_topology_tag(state, tag, e)?;

    if try_open_track(state, tag, e)? {
        return Ok(());
    }
    if tag == "Devices" && state.active_track.is_some() {
        state.devices_depth_stack.push(state.tag_stack.len());
        return Ok(());
    }
    if try_open_device(state, tag) {
        return Ok(());
    }

    if !state.device_stack.is_empty() {
        handle_device_inner_tag(state, tag, e)?;
        return Ok(());
    }

    if state.active_track.is_some()
        && matches!(
            tag,
            "UserName"
                | "EffectiveName"
                | "TrackGroupId"
                | "Freeze"
                | "TakeLane"
                | "Manual"
                | "Target"
                | "MidiClip"
                | "AudioClip"
                | "AutomationEnvelope"
        )
    {
        handle_track_inner_tag(state, tag, e)?;
        return Ok(());
    }

    let parent = state.parent_tag().unwrap_or("").to_owned();
    if state.midi_clip.is_some() {
        handle_midi_clip_tag(state, tag, e)?;
    } else if state.audio_clip.is_some() {
        handle_audio_clip_tag(state, tag, e)?;
    } else if let Some(env) = state.envelope.as_mut() {
        match tag {
            "PointeeId" if parent == "EnvelopeTarget" => {
                let parsed_id = read_attr_value(e)?.and_then(|s| s.parse::<u64>().ok());
                if let Some(id) = parsed_id
                    && state.observed_pointee_ref_ids.len() < MAX_SNAPSHOT_POINTEE_IDS
                {
                    state.observed_pointee_ref_ids.insert(id);
                }
                env.target_pointee_id = parsed_id;
            }
            "FloatEvent" => {
                env.point_count = env.point_count.saturating_add(1);
                if let (Some(beat), Some(bpm)) = (
                    read_attr_string(e, "Time")?.and_then(|s| s.parse::<f64>().ok()),
                    read_attr_string(e, "Value")?.and_then(|s| s.parse::<f64>().ok()),
                ) {
                    env.points.push(TempoPoint { beat, bpm });
                }
            }
            "BoolEvent" => {
                env.point_count = env.point_count.saturating_add(1);
                if let (Some(beat), Some(raw_val)) = (
                    read_attr_string(e, "Time")?.and_then(|s| s.parse::<f64>().ok()),
                    read_attr_string(e, "Value")?,
                ) {
                    let active =
                        raw_val.trim().eq_ignore_ascii_case("true") || raw_val.trim() == "1";
                    env.bool_points.push((beat, active));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn finalize_device(dev: DeviceFrame, track: &mut TrackFrame) {
    let kind = match dev.flavor {
        DeviceFlavor::Rack => return,
        DeviceFlavor::Native => RawPluginKind::AbletonNative {
            device_tag: dev.tag_name,
        },
        DeviceFlavor::MaxForLive => {
            let resolved_rel = dev.m4l_rel_path.or_else(|| {
                if dev.m4l_path_parts.is_empty() && dev.m4l_name.is_none() {
                    None
                } else {
                    let mut parts = dev.m4l_path_parts;
                    if let Some(name) = dev.m4l_name {
                        parts.push(name);
                    }
                    Some(parts.join("/"))
                }
            });
            RawPluginKind::MaxForLive {
                amxd_rel_path: resolved_rel,
            }
        }
        DeviceFlavor::Plugin => match dev.plugin_subtype {
            Some(PluginSubtype::Vst2) => RawPluginKind::Vst2 {
                unique_id: dev.vst2_uid.unwrap_or(0),
                buffer_raw: dev.buffer_text,
            },
            Some(PluginSubtype::Vst3) => RawPluginKind::Vst3 {
                fields: [
                    dev.vst3_fields[0].unwrap_or(0),
                    dev.vst3_fields[1].unwrap_or(0),
                    dev.vst3_fields[2].unwrap_or(0),
                    dev.vst3_fields[3].unwrap_or(0),
                ],
                preset_buffer_raw: dev.buffer_text,
            },
            Some(PluginSubtype::Au) => RawPluginKind::AudioUnit {
                manufacturer: dev.au_mfr,
                component_type: dev.au_type,
                component_sub_type: dev.au_sub,
            },
            None => return,
        },
    };
    track.devices.push(RawTrackDevice {
        is_on: dev.is_on,
        kind,
    });
}

fn finalize_midi_clip(state: &mut ParserState) {
    if let Some(mut clip) = state.midi_clip.take()
        && !clip.disabled
        && !clip.in_session_slot
        && let Some(tr) = state.active_track.as_mut()
    {
        for note in &mut clip.notes {
            note.clip_start_beat = clip.start_beat;
            note.clip_end_beat = clip.end_beat;
            note.loop_start_beat = clip.loop_start_beat;
            note.loop_end_beat = clip.loop_end_beat;
            note.loop_on = clip.loop_on;
            note.start_relative_beat = clip.start_relative_beat;
        }
        if clip.end_beat > clip.start_beat {
            tr.midi_clip_count = tr.midi_clip_count.saturating_add(1);
        }
        if clip.end_beat > clip.start_beat && !clip.notes.is_empty() {
            tr.active_clip_spans.push(ClipTimeSpan {
                start_beat: clip.start_beat,
                end_beat: clip.end_beat,
                loop_start_beat: clip.loop_start_beat,
                loop_end_beat: clip.loop_end_beat,
            });
        }
        state.pending_notes.extend(clip.notes);
        if clip.mpe_count > 0 {
            *state
                .pending_mpe_by_track
                .entry(clip.track_index)
                .or_insert(0) += clip.mpe_count;
        }
    }
}

fn finalize_audio_clip(state: &mut ParserState) {
    if let Some(clip) = state.audio_clip.take()
        && !clip.disabled
        && !clip.in_session_slot
        && !clip.in_take_lane
        && let Some(tr) = state.active_track.as_mut()
    {
        if clip.in_freeze_sequencer && !tr.is_frozen {
            return;
        }
        if !clip.in_freeze_sequencer && tr.is_frozen && tr.kind == TrackKind::Audio {
            return;
        }
        if clip.end_beat > clip.start_beat {
            let span_loop_end = if clip.loop_end_beat > clip.loop_start_beat {
                clip.loop_end_beat
            } else {
                clip.end_beat - clip.start_beat
            };
            tr.active_clip_spans.push(ClipTimeSpan {
                start_beat: clip.start_beat,
                end_beat: clip.end_beat,
                loop_start_beat: clip.loop_start_beat,
                loop_end_beat: span_loop_end,
            });
        }
        let rel = clip.relative_path_attr.or_else(|| {
            if clip.path_elements.is_empty() && clip.file_name.is_none() {
                None
            } else {
                let mut parts = clip.path_elements;
                if let Some(name) = clip.file_name {
                    parts.push(name);
                }
                Some(parts.join("/"))
            }
        });
        state.raw_audio_clips.push(RawAudioClipSample {
            track_index: clip.track_index,
            clip_start_beat: clip.start_beat,
            clip_end_beat: clip.end_beat,
            sample_volume: clip.sample_volume,
            is_warped: clip.is_warped,
            loop_on: clip.loop_on,
            loop_start_beat: clip.loop_start_beat,
            loop_end_beat: clip.loop_end_beat,
            start_relative_beat: clip.start_relative_beat,
            relative_path: rel,
            external_abs_path: clip.external_abs_path,
            original_file_size: clip.original_file_size,
            original_crc: clip.original_crc,
            last_mod_date_unix: clip.last_mod_date_unix,
            default_duration_samples: clip.default_duration_samples,
            default_sample_rate: clip.default_sample_rate,
            warp_markers: clip.warp_markers,
            in_take_lane: clip.in_take_lane,
            in_freeze_sequencer: clip.in_freeze_sequencer,
        });
    }
}

fn finalize_track(state: &mut ParserState) {
    if let Some(tr) = state.active_track.take() {
        state.track_volume_target_ids.push(tr.volume_target_id);
        state.track_speaker_target_ids.push(tr.speaker_target_id);
        let local_name = tr.user_name.or(tr.effective_name);
        state.tracks.push(RawTrackData {
            track_index: tr.track_index,
            xml_track_id: tr.xml_track_id,
            track_group_id: tr.track_group_id,
            kind: tr.kind,
            local_name,
            is_frozen: tr.is_frozen,
            speaker_enabled: tr.speaker_enabled,
            volume_linear: tr.volume_linear,
            volume_automation_points: Vec::new(),
            audio_out_target: tr.audio_out_target,
            midi_in_target: tr.midi_in_target,
            midi_out_target: tr.midi_out_target,
            midi_clip_count: tr.midi_clip_count,
            active_clip_spans: tr.active_clip_spans,
            automation_envelope_count: tr.automation_envelope_count,
            automation_point_count: tr.automation_point_count,
            take_lane_count: tr.take_lane_count,
            devices: tr.devices,
        });
    }
}

fn handle_end_tag(state: &mut ParserState, tag: &str) {
    if tag == "Buffer" {
        state.capturing_buffer_text = false;
    }

    if state
        .device_stack
        .last()
        .is_some_and(|d| d.depth == state.tag_stack.len())
        && let Some(dev) = state.device_stack.pop()
        && let Some(tr) = state.active_track.as_mut()
    {
        finalize_device(dev, tr);
    }

    if tag == "Devices"
        && state
            .devices_depth_stack
            .last()
            .is_some_and(|&d| d == state.tag_stack.len())
    {
        state.devices_depth_stack.pop();
    }

    match tag {
        "MidiClip" => finalize_midi_clip(state),
        "AudioClip" => finalize_audio_clip(state),
        "AutomationEnvelope" => {
            if let Some(env) = state.envelope.take() {
                if let Some(tr) = state.active_track.as_mut() {
                    tr.automation_point_count =
                        tr.automation_point_count.saturating_add(env.point_count);
                }
                if let Some(target_id) = env.target_pointee_id {
                    if !env.points.is_empty() {
                        state.envelopes_by_target.insert(target_id, env.points);
                    }
                    if !env.bool_points.is_empty() {
                        state
                            .bool_envelopes_by_target
                            .insert(target_id, env.bool_points);
                    }
                }
            }
        }
        "MidiTrack" | "AudioTrack" | "ReturnTrack" | "GroupTrack" | "MasterTrack" | "MainTrack" => {
            finalize_track(state);
        }
        _ => {}
    }
}

fn extract_gain_points(target_id: u64, map: &HashMap<u64, Vec<TempoPoint>>) -> Vec<(f64, f64)> {
    let Some(raw_pts) = map.get(&target_id) else {
        return Vec::new();
    };
    let mut pts: Vec<(f64, f64)> = raw_pts
        .iter()
        .filter(|pt| pt.beat.is_finite() && pt.bpm.is_finite() && pt.bpm >= 0.0)
        .map(|pt| (pt.beat, pt.bpm))
        .collect();
    pts.sort_by(|a, b| a.0.total_cmp(&b.0));
    pts
}

fn extract_speaker_points(
    target_id: u64,
    map: &HashMap<u64, Vec<(f64, bool)>>,
) -> Vec<(f64, bool)> {
    let Some(raw_pts) = map.get(&target_id) else {
        return Vec::new();
    };
    let mut pts: Vec<(f64, bool)> = raw_pts
        .iter()
        .copied()
        .filter(|(beat, _)| beat.is_finite())
        .collect();
    // Stable sort preserves same-beat transition ordering (e.g. `(0.0, true), (0.0, false)`).
    pts.sort_by(|a, b| a.0.total_cmp(&b.0));
    pts
}

fn eval_gain_envelope(points: &[(f64, f64)], beat: f64, fallback_value: f64) -> f64 {
    if points.is_empty() {
        return fallback_value;
    }
    if beat <= points[0].0 {
        return points[0].1;
    }
    let last = points.len() - 1;
    if beat >= points[last].0 {
        return points[last].1;
    }
    let next_idx = points.partition_point(|p| p.0 <= beat);
    let idx = next_idx.saturating_sub(1);
    let (b0, v0) = points[idx];
    let (b1, v1) = points[next_idx];
    let span = b1 - b0;
    if span.abs() <= 1e-12 {
        return v0;
    }
    let frac = ((beat - b0) / span).clamp(0.0, 1.0);
    v0 + frac * (v1 - v0)
}

fn eval_gain_just_before(points: &[(f64, f64)], beat: f64, fallback_value: f64) -> f64 {
    if points.is_empty() {
        return fallback_value;
    }
    let idx_at = points.partition_point(|p| p.0 < beat);
    if idx_at == 0 {
        return points[0].1;
    }
    if idx_at < points.len() && (points[idx_at].0 - beat).abs() <= 1e-12 {
        return points[idx_at].1;
    }
    eval_gain_envelope(points, beat, fallback_value)
}

fn combine_volume_and_speaker_automation(
    vol_pts: &[(f64, f64)],
    spk_pts: &[(f64, bool)],
    fallback_vol: f64,
    fallback_spk: bool,
) -> Vec<(f64, f64)> {
    let mut times: Vec<f64> = Vec::with_capacity(vol_pts.len() + spk_pts.len());
    times.extend(vol_pts.iter().map(|&(t, _)| t));
    times.extend(spk_pts.iter().map(|&(t, _)| t));
    times.sort_by(f64::total_cmp);
    times.dedup_by(|a, b| (*a - *b).abs() <= 1e-12);

    let mut out = Vec::with_capacity(times.len() * 2);
    for t in times {
        let vol_before = eval_gain_just_before(vol_pts, t, fallback_vol);
        let vol_after = eval_gain_envelope(vol_pts, t, fallback_vol);
        let spk_before = spk_pts
            .iter()
            .rfind(|&&(bt, _)| bt < t - 1e-12)
            .map_or(fallback_spk, |&(_, v)| v);
        let spk_after = spk_pts
            .iter()
            .rfind(|&&(bt, _)| bt <= t + 1e-12)
            .map_or(spk_before, |&(_, v)| v);
        let g_before = if spk_before { vol_before } else { 0.0 };
        let g_after = if spk_after { vol_after } else { 0.0 };
        if !out.is_empty() && (g_before - g_after).abs() > 1e-12 {
            out.push((t, g_before));
        }
        out.push((t, g_after));
    }
    out
}

fn resolve_volume_automations(state: &mut ParserState) -> Vec<(f64, f64)> {
    for ((tr, vol_opt), spk_opt) in state
        .tracks
        .iter_mut()
        .zip(state.track_volume_target_ids.iter())
        .zip(state.track_speaker_target_ids.iter())
    {
        let vol_pts = vol_opt.map_or_else(Vec::new, |tid| {
            extract_gain_points(tid, &state.envelopes_by_target)
        });
        let spk_pts = spk_opt.map_or_else(Vec::new, |tid| {
            extract_speaker_points(tid, &state.bool_envelopes_by_target)
        });
        if spk_pts.is_empty() {
            tr.volume_automation_points = vol_pts;
        } else {
            if spk_pts.iter().any(|&(_, on)| on) {
                tr.speaker_enabled = true;
            }
            tr.volume_automation_points = combine_volume_and_speaker_automation(
                &vol_pts,
                &spk_pts,
                tr.volume_linear,
                tr.speaker_enabled,
            );
        }
    }
    state.master_volume_target_id.map_or_else(Vec::new, |tid| {
        extract_gain_points(tid, &state.envelopes_by_target)
    })
}

fn normalize_tempo_automation(
    initial_bpm: f64,
    mut raw_points: Vec<TempoPoint>,
) -> TempoAutomationMap {
    raw_points.retain(|pt| pt.beat.is_finite() && pt.bpm.is_finite() && pt.bpm > 0.0);
    raw_points.sort_by(|a, b| a.beat.total_cmp(&b.beat));

    let mut effective_initial_bpm = initial_bpm;
    let first_non_neg_idx = raw_points.partition_point(|pt| pt.beat < 0.0);
    let mut points = Vec::with_capacity(raw_points.len() - first_non_neg_idx + 1);
    if first_non_neg_idx > 0 {
        let last_neg = &raw_points[first_non_neg_idx - 1];
        if last_neg.beat > -1000.0 {
            if let Some(first_non_neg) = raw_points.get(first_non_neg_idx) {
                if first_non_neg.beat > 0.0 {
                    let frac = (0.0 - last_neg.beat) / (first_non_neg.beat - last_neg.beat);
                    let interp_bpm = last_neg.bpm + frac * (first_non_neg.bpm - last_neg.bpm);
                    effective_initial_bpm = interp_bpm;
                    points.push(TempoPoint {
                        beat: 0.0,
                        bpm: interp_bpm,
                    });
                } else {
                    effective_initial_bpm = first_non_neg.bpm;
                }
            } else {
                effective_initial_bpm = last_neg.bpm;
            }
        } else {
            // Ableton pre-zero sentinel (e.g. Time="-63072000") sets initial hold BPM at beat 0.0.
            effective_initial_bpm = last_neg.bpm;
        }
    }
    points.extend(raw_points.into_iter().skip(first_non_neg_idx));

    TempoAutomationMap {
        initial_bpm: effective_initial_bpm,
        points,
    }
}

/// Parses an `.als` payload in streaming mode with explicit decompression limit (`512 MiB` in prod).
pub fn parse_als_stream_with_limit(
    als_bytes: &[u8],
    timestamp_utc: i64,
    limit_bytes: u64,
) -> Result<ParsedAlsDocument, AbletonError> {
    let stream = open_bounded_als_stream(als_bytes, limit_bytes)?;
    let mut reader = Reader::from_reader(stream);
    reader.config_mut().trim_text(true);

    let mut buf = Vec::with_capacity(8192);
    let mut state = ParserState::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => return Err(AbletonError::ForbiddenXmlEntity),
            Ok(Event::GeneralRef(ref g)) if !is_allowed_xml_general_ref(g.as_ref()) => {
                return Err(AbletonError::ForbiddenXmlEntity);
            }
            Ok(Event::Start(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                state.tag_stack.push(tag.clone());
                handle_start_tag(&mut state, &tag, e)?;
            }
            Ok(Event::Empty(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                state.tag_stack.push(tag.clone());
                handle_start_tag(&mut state, &tag, e)?;
                handle_end_tag(&mut state, &tag);
                state.tag_stack.pop();
            }
            Ok(Event::End(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                handle_end_tag(&mut state, &tag);
                state.tag_stack.pop();
            }
            Ok(Event::Text(ref t)) if state.capturing_buffer_text => {
                if let Some(dev) = state.device_stack.last_mut() {
                    dev.buffer_text.push_str(t.as_ref());
                }
            }
            Err(quick_xml::Error::Io(ref io_err)) => {
                return Err(map_stream_io_error(io_err, limit_bytes));
            }
            Err(e) => return Err(AbletonError::MalformedXml(e.to_string())),
            _ => {}
        }
        buf.clear();
    }

    let master_volume_automation = resolve_volume_automations(&mut state);
    let host_metadata = state.host_metadata.ok_or_else(|| {
        AbletonError::InvalidRootElement("missing <Ableton> root element".to_owned())
    })?;
    let snapshot_blake3 = reader.into_inner().into_inner().into_blake3_hex();
    let mut observed_pointee_ids = state.topology.observed_pointee_ids();
    for id in state.observed_pointee_ref_ids.iter().copied() {
        if observed_pointee_ids.len() >= MAX_SNAPSHOT_POINTEE_IDS {
            break;
        }
        observed_pointee_ids.insert(id);
    }
    let topology = state.topology.finalize();

    let tempo_points = state
        .master_tempo_target_id
        .and_then(|id| state.envelopes_by_target.remove(&id))
        .unwrap_or_default();
    let tempo_automation = normalize_tempo_automation(state.master_initial_bpm, tempo_points);

    let main_snapshot = SnapshotCounts {
        timestamp_utc,
        snapshot_blake3,
        midi_tracks_count: state.midi_tracks_count,
        audio_tracks_count: state.audio_tracks_count,
        return_tracks_count: state.return_tracks_count,
        group_tracks_count: state.group_tracks_count,
        has_master_or_main_track: state.has_master_or_main_track,
        midi_note_events_count: state.midi_note_events_count,
        automation_envelopes_count: state.automation_envelopes_count,
        observed_pointee_ids,
        observed_plugin_uids: BTreeSet::new(),
    };

    Ok(ParsedAlsDocument {
        host_metadata,
        topology,
        main_snapshot,
        tracks: state.tracks,
        pending_notes: state.pending_notes,
        pending_mpe_by_track: state.pending_mpe_by_track,
        raw_audio_clips: state.raw_audio_clips,
        tempo_automation,
        master_volume_linear: state.master_volume_linear,
        master_volume_automation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    #[test]
    fn ableton_negative_tempo_sentinel_is_normalized_to_non_negative_points() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="11.2_11200" Creator="Ableton Live 11.2">
  <LiveSet>
    <NextPointeeId Value="100"/>
    <Tracks/>
    <MainTrack>
      <DeviceChain>
        <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
        <Mixer>
          <Speaker><Manual Value="true"/></Speaker>
          <Volume><Manual Value="1.0"/></Volume>
          <Tempo>
            <Manual Value="120.0"/>
            <AutomationTarget Id="8"/>
          </Tempo>
        </Mixer>
        <AutomationEnvelopes>
          <Envelopes>
            <AutomationEnvelope Id="1">
              <EnvelopeTarget><PointeeId Value="8"/></EnvelopeTarget>
              <Automation>
                <Events>
                  <FloatEvent Id="0" Time="-63072000" Value="78.5"/>
                  <FloatEvent Id="1" Time="320" Value="78.5"/>
                </Events>
              </Automation>
            </AutomationEnvelope>
          </Envelopes>
        </AutomationEnvelopes>
      </DeviceChain>
    </MainTrack>
  </LiveSet>
</Ableton>"#;

        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(xml.as_bytes()).expect("gz write");
        let gz = enc.finish().expect("gz finish");

        let parsed = parse_als_stream_with_limit(&gz, 1_796_800_000, 1_048_576).expect("parse als");
        assert!((parsed.tempo_automation.initial_bpm - 78.5).abs() < 1e-9);
        assert!(
            parsed
                .tempo_automation
                .points
                .iter()
                .all(|pt| pt.beat >= 0.0),
            "tempo points must never retain negative Ableton sentinel beats: {:?}",
            parsed.tempo_automation.points
        );
    }

    /// Real Live 12.2 / 11.3.10 headers encode only the schema family in `MinorVersion`
    /// (`12.0_12203`, `11.0_11300`). The signed digest value stays frozen on the schema minor,
    /// while user-facing diagnostics must report the real application release from `Creator`.
    #[test]
    fn real_live_headers_keep_schema_minor_but_display_creator_release() {
        let cases = [
            ("12.0_12203", "Ableton Live 12.2", 12, "12.2"),
            ("11.0_11300", "Ableton Live 11.3.10", 11, "11.3.10"),
        ];
        for (minor_attr, creator, expected_major, expected_display) in cases {
            let xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="{minor_attr}" SchemaChangeCount="3" Creator="{creator}">
  <LiveSet><NextPointeeId Value="10"/><Tracks/></LiveSet>
</Ableton>"#
            );
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(xml.as_bytes()).expect("gz write");
            let gz = enc.finish().expect("gz finish");

            let parsed =
                parse_als_stream_with_limit(&gz, 1_796_800_000, 1_048_576).expect("parse als");
            assert_eq!(parsed.host_metadata.major_version, expected_major);
            assert_eq!(
                parsed.host_metadata.minor_version, 0,
                "signed digest minor must remain the schema-family value for reproducibility"
            );
            assert_eq!(parsed.host_metadata.display_version(), expected_display);
        }
    }
}
