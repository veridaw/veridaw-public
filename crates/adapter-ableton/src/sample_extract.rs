//! Sample provenance extraction (`AudioClip`, `SampleRef`, `WarpMarkers`, `TakeLanes`).

use crate::error::AbletonError;
use crate::plugin_extract::sanitize_relative_path;
use forensic_types::{Blake3Hex, SampleCategory, SampleProvenanceRecord, WarpMarkerPoint};

/// Raw audio clip metadata collected while streaming `<AudioClip>`.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct RawAudioClipSample {
    pub track_index: u32,
    pub clip_start_beat: f64,
    pub clip_end_beat: f64,
    pub sample_volume: f64,
    pub is_warped: bool,
    pub loop_on: bool,
    pub loop_start_beat: f64,
    pub loop_end_beat: f64,
    pub start_relative_beat: f64,
    pub relative_path: Option<String>,
    pub external_abs_path: Option<String>,
    pub original_file_size: Option<u64>,
    pub original_crc: Option<u32>,
    pub last_mod_date_unix: Option<i64>,
    pub default_duration_samples: Option<f64>,
    pub default_sample_rate: Option<f64>,
    pub warp_markers: Vec<WarpMarkerPoint>,
    pub in_take_lane: bool,
    pub in_freeze_sequencer: bool,
}

const EXTERNAL_AUDIO_EXTENSIONS: &[&str] = &[
    ".wav", ".aif", ".aiff", ".flac", ".mp3", ".ogg", ".m4a", ".rx2", ".alc", ".caf", ".opus",
    ".wma",
];

fn is_external_audio_sample_ref(raw: &str) -> bool {
    if raw.contains('\0') {
        return false;
    }
    let normalized = raw.replace('\\', "/");
    let lower = normalized.trim().to_ascii_lowercase();
    EXTERNAL_AUDIO_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn hash_external_sample_ref(raw_path: &str, clip: &RawAudioClipSample) -> Blake3Hex {
    let normalized = raw_path.replace('\\', "/");
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"VERIDAW-EXT-SAMPLE-V1\0");
    hasher.update(normalized.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(&clip.original_file_size.unwrap_or(0).to_le_bytes());
    hasher.update(&clip.original_crc.unwrap_or(0).to_le_bytes());
    hasher.update(&clip.last_mod_date_unix.unwrap_or(0).to_le_bytes());
    Blake3Hex::from_bytes(*hasher.finalize().as_bytes())
}

/// Classifies a normalized project-relative sample path by Ableton directory convention.
#[must_use]
pub fn classify_sample_path(normalized_rel_path: &str) -> SampleCategory {
    let lower = normalized_rel_path.to_ascii_lowercase();
    if lower.starts_with("samples/recorded/") || lower.contains("/samples/recorded/") {
        SampleCategory::Recorded
    } else if lower.starts_with("samples/processed/freeze/")
        || lower.contains("/samples/processed/freeze/")
    {
        SampleCategory::ProcessedFreeze
    } else if lower.starts_with("samples/imported/") || lower.contains("/samples/imported/") {
        SampleCategory::Imported
    } else {
        SampleCategory::Other
    }
}

/// Local-only reference to an active audio sample clip on disk (never serialized into `ForensicDigest`).
#[derive(Debug, Clone)]
pub struct LocalSampleAsset {
    /// `BLAKE3` identifier matching the corresponding [`SampleProvenanceRecord`].
    pub sample_id_blake3: Blake3Hex,
    /// Normalized safe project-relative asset path (local RAM only).
    pub sanitized_rel_path: String,
    /// Provenance bucket inferred from Ableton's `Samples/` layout.
    pub category: SampleCategory,
    /// Active source track index.
    pub track_index: u32,
    /// Arrangement clip start position in beats.
    pub clip_start_beat: f64,
    /// Arrangement clip end position in beats.
    pub clip_end_beat: f64,
    /// Linear volume multiplier of the hosting audio track.
    pub track_volume_linear: f64,
    /// Time-varying mixer volume automation breakpoints `(beat, linear_gain)`.
    pub track_volume_automation: Vec<(f64, f64)>,
    /// Warp anchor points for timeline alignment.
    pub warp_markers: Vec<WarpMarkerPoint>,
    /// Whether Ableton clip warping is enabled (`IsWarped`).
    pub is_warped: bool,
    /// Whether Ableton clip looping is enabled (`LoopOn`).
    pub loop_on: bool,
    /// Loop start anchor in beats (or seconds when `is_warped == false`).
    pub loop_start_beat: f64,
    /// Loop end anchor in beats (or seconds when `is_warped == false`).
    pub loop_end_beat: f64,
    /// Relative start offset inside loop (`StartRelative`).
    pub start_relative_beat: f64,
}

/// Local-only reference to an unconsolidated external audio sample outside `project_root` (RAM only).
#[derive(Debug, Clone)]
pub struct ExternalSampleRef {
    /// `BLAKE3` identifier matching the corresponding [`SampleProvenanceRecord`].
    pub sample_id_blake3: Blake3Hex,
    /// Raw relative path from `<RelativePath Value="..."/>` (optional, RAM only).
    pub raw_relative_path: Option<String>,
    /// Raw path from `<Path Value="..."/>` (optional, RAM only).
    pub raw_abs_path: Option<String>,
    /// Provenance bucket inferred (`Imported`).
    pub category: SampleCategory,
    /// Active source track index.
    pub track_index: u32,
    /// Arrangement clip start position in beats.
    pub clip_start_beat: f64,
    /// Arrangement clip end position in beats.
    pub clip_end_beat: f64,
    /// Linear volume multiplier of the hosting audio track.
    pub track_volume_linear: f64,
    /// Time-varying mixer volume automation breakpoints `(beat, linear_gain)`.
    pub track_volume_automation: Vec<(f64, f64)>,
    /// Warp anchor points for timeline alignment.
    pub warp_markers: Vec<WarpMarkerPoint>,
    /// Whether Ableton clip warping is enabled (`IsWarped`).
    pub is_warped: bool,
    /// Whether Ableton clip looping is enabled (`LoopOn`).
    pub loop_on: bool,
    /// Loop start anchor in beats (or seconds when `is_warped == false`).
    pub loop_start_beat: f64,
    /// Loop end anchor in beats (or seconds when `is_warped == false`).
    pub loop_end_beat: f64,
    /// Relative start offset inside loop (`StartRelative`).
    pub start_relative_beat: f64,
}

/// Converts raw parsed audio clips into anonymized `SampleProvenanceRecord` items.
pub fn finalize_sample_provenances<F>(
    raw_clips: &[RawAudioClipSample],
    active_flags: &[bool],
    track_has_take_lanes: &[bool],
    read_asset: F,
) -> Result<Vec<SampleProvenanceRecord>, AbletonError>
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, AbletonError>,
{
    let (records, _, _) = finalize_sample_provenances_and_externals(
        raw_clips,
        active_flags,
        track_has_take_lanes,
        &[],
        &[],
        read_asset,
    )?;
    Ok(records)
}

/// Converts raw parsed audio clips into anonymized [`SampleProvenanceRecord`] items paired with
/// local-only [`LocalSampleAsset`] path mappings for in-host `DSP` inspection.
pub fn finalize_sample_provenances_with_assets<F>(
    raw_clips: &[RawAudioClipSample],
    active_flags: &[bool],
    track_has_take_lanes: &[bool],
    track_volumes: &[f64],
    read_asset: F,
) -> Result<(Vec<SampleProvenanceRecord>, Vec<LocalSampleAsset>), AbletonError>
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, AbletonError>,
{
    let (records, local_assets, _) = finalize_sample_provenances_and_externals(
        raw_clips,
        active_flags,
        track_has_take_lanes,
        track_volumes,
        &[],
        read_asset,
    )?;
    Ok((records, local_assets))
}

fn resolve_clip_hash_and_origin<F>(
    clip: &RawAudioClipSample,
    read_asset: &mut F,
) -> Result<(SampleCategory, Blake3Hex, Option<String>, Option<String>), AbletonError>
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, AbletonError>,
{
    let Some(raw_path) = &clip.relative_path else {
        let digest = Blake3Hex::from_bytes(*blake3::hash(b"inline-sample").as_bytes());
        return Ok((SampleCategory::Other, digest, None, None));
    };
    if raw_path.contains('\0') {
        return Err(AbletonError::PathTraversalAttempt(raw_path.clone()));
    }
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        let digest = Blake3Hex::from_bytes(*blake3::hash(b"inline-sample").as_bytes());
        return Ok((SampleCategory::Other, digest, None, None));
    }
    match sanitize_relative_path(raw_path) {
        Ok(safe_rel) => {
            let cat = classify_sample_path(&safe_rel);
            let mut hasher = blake3::Hasher::new();
            hasher.update(safe_rel.as_bytes());
            if let Some(bytes) = read_asset(&safe_rel)? {
                hasher.update(&bytes);
            }
            let digest = Blake3Hex::from_bytes(*hasher.finalize().as_bytes());
            Ok((cat, digest, Some(safe_rel), None))
        }
        Err(AbletonError::PathTraversalAttempt(_)) if is_external_audio_sample_ref(raw_path) => {
            // Ableton unconsolidated projects reference external library audio with `../`
            // or absolute paths; hash metadata without escaping `project_root` on disk.
            let digest = hash_external_sample_ref(raw_path, clip);
            Ok((
                SampleCategory::Imported,
                digest,
                None,
                Some(trimmed.to_owned()),
            ))
        }
        Err(err) => Err(err),
    }
}

fn infer_clip_duration_seconds(clip: &RawAudioClipSample) -> f64 {
    match (clip.default_duration_samples, clip.default_sample_rate) {
        (Some(frames), Some(sr)) if sr > 0.0 && frames >= 0.0 => frames / sr,
        _ => match (clip.warp_markers.first(), clip.warp_markers.last()) {
            (Some(first), Some(last)) if last.sec_time > first.sec_time => {
                last.sec_time - first.sec_time
            }
            _ => 0.0,
        },
    }
}

/// Complete sample extraction bundle containing zero-knowledge records plus RAM-only asset refs.
pub type SampleExtractionBundle = (
    Vec<SampleProvenanceRecord>,
    Vec<LocalSampleAsset>,
    Vec<ExternalSampleRef>,
);

/// Converts raw parsed audio clips into anonymized [`SampleProvenanceRecord`] items, in-project
/// [`LocalSampleAsset`] mappings, and opt-in [`ExternalSampleRef`] links (both strictly RAM-only).
pub fn finalize_sample_provenances_and_externals<F>(
    raw_clips: &[RawAudioClipSample],
    active_flags: &[bool],
    track_has_take_lanes: &[bool],
    track_volumes: &[f64],
    track_volume_automations: &[Vec<(f64, f64)>],
    mut read_asset: F,
) -> Result<SampleExtractionBundle, AbletonError>
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, AbletonError>,
{
    let mut records = Vec::new();
    let mut local_assets = Vec::new();
    let mut external_refs = Vec::new();

    for clip in raw_clips {
        if clip.in_take_lane {
            continue;
        }
        let track_active = active_flags
            .get(clip.track_index as usize)
            .copied()
            .unwrap_or(false);
        if !track_active {
            continue;
        }

        let (category, sample_id_blake3, safe_rel_opt, external_rel_opt) =
            resolve_clip_hash_and_origin(clip, &mut read_asset)?;
        let duration_seconds = infer_clip_duration_seconds(clip);
        let has_take_lanes = clip.in_take_lane
            || track_has_take_lanes
                .get(clip.track_index as usize)
                .copied()
                .unwrap_or(false);
        let clip_gain = if clip.sample_volume.is_finite() && clip.sample_volume >= 0.0 {
            clip.sample_volume
        } else {
            1.0
        };
        let track_volume_linear = track_volumes
            .get(clip.track_index as usize)
            .copied()
            .unwrap_or(1.0)
            * clip_gain;
        let track_volume_automation: Vec<(f64, f64)> = track_volume_automations
            .get(clip.track_index as usize)
            .map(|pts| pts.iter().map(|&(b, g)| (b, g * clip_gain)).collect())
            .unwrap_or_default();

        if let Some(sanitized_rel_path) = safe_rel_opt {
            local_assets.push(LocalSampleAsset {
                sample_id_blake3: sample_id_blake3.clone(),
                sanitized_rel_path,
                category,
                track_index: clip.track_index,
                clip_start_beat: clip.clip_start_beat,
                clip_end_beat: clip.clip_end_beat,
                track_volume_linear,
                track_volume_automation: track_volume_automation.clone(),
                warp_markers: clip.warp_markers.clone(),
                is_warped: clip.is_warped,
                loop_on: clip.loop_on,
                loop_start_beat: clip.loop_start_beat,
                loop_end_beat: clip.loop_end_beat,
                start_relative_beat: clip.start_relative_beat,
            });
        } else if external_rel_opt.is_some()
            || clip
                .external_abs_path
                .as_deref()
                .is_some_and(is_external_audio_sample_ref)
        {
            external_refs.push(ExternalSampleRef {
                sample_id_blake3: sample_id_blake3.clone(),
                raw_relative_path: external_rel_opt,
                raw_abs_path: clip.external_abs_path.clone(),
                category,
                track_index: clip.track_index,
                clip_start_beat: clip.clip_start_beat,
                clip_end_beat: clip.clip_end_beat,
                track_volume_linear,
                track_volume_automation,
                warp_markers: clip.warp_markers.clone(),
                is_warped: clip.is_warped,
                loop_on: clip.loop_on,
                loop_start_beat: clip.loop_start_beat,
                loop_end_beat: clip.loop_end_beat,
                start_relative_beat: clip.start_relative_beat,
            });
        }

        records.push(SampleProvenanceRecord {
            sample_id_blake3,
            category,
            original_file_size: clip.original_file_size,
            original_crc: clip.original_crc,
            last_mod_date_unix: clip.last_mod_date_unix,
            duration_seconds,
            warp_markers: clip.warp_markers.clone(),
            track_index: clip.track_index,
            clip_start_beat: clip.clip_start_beat,
            clip_end_beat: clip.clip_end_beat,
            has_take_lanes,
            bwf_bext: None,
            preexisting_c2pa_generative: false,
        });
    }
    Ok((records, local_assets, external_refs))
}
