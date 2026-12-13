use forensic_types::{
    BandCorrelations, LocalMidiActivityEvent, TempoAutomationMap, WarpMarkerPoint,
};

use crate::butterworth::zero_phase_butterworth_bandpass;
use crate::error::DspExtractorError;
use crate::tempo_map::{beats_to_seconds, seconds_to_beats, warp_beat_to_seconds};

/// Envelope temporal grid resolution (`0.25 s`, i.e., `4 Hz`).
pub const CORRELATION_GRID_STEP_SECONDS: f64 = 0.25;

/// Symmetric temporal shift search radius around `0.0 s` (`±15.0 s`).
pub const MAX_LAG_SEARCH_SECONDS: f64 = 15.0;

pub(crate) const BAND_LOW_HZ: (f64, f64) = (20.0, 150.0);
pub(crate) const BAND_MID_HZ: (f64, f64) = (150.0, 4000.0);
pub(crate) const BAND_HIGH_HZ: (f64, f64) = (4000.0, 16_000.0);

const WEIGHT_LOW: f64 = 0.35;
const WEIGHT_MID: f64 = 0.45;
const WEIGHT_HIGH: f64 = 0.20;

/// Audio clip placed on the Ableton Live Arrangement timeline for zero-knowledge correlation.
#[derive(Debug, Clone)]
pub struct ArrangementAudioClip<'a> {
    /// Decoded mono `PCM` samples of the clip.
    pub mono_samples: &'a [f64],
    /// Sample rate of `mono_samples` in Hz.
    pub sample_rate_hz: u32,
    /// Arrangement start position in beats.
    pub start_beat: f64,
    /// Arrangement end position in beats.
    pub end_beat: f64,
    /// Internal sample offset in seconds (`SampleOffset`).
    pub sample_offset_seconds: f64,
    /// Linear track gain multiplier `[0.0, ...]`.
    pub track_gain_linear: f64,
    /// Optional time-varying track mixer volume automation breakpoints `(beat, linear_gain)`.
    pub volume_automation: &'a [(f64, f64)],
    /// Optional warp markers mapping clip beats to source sample seconds.
    pub warp_markers: &'a [WarpMarkerPoint],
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

/// Evaluates a piecewise-linear Ableton automation envelope at `beat`, returning `fallback_value`
/// when empty and preserving instantaneous step jumps at duplicate timestamps.
#[must_use]
pub fn eval_automation_envelope(points: &[(f64, f64)], beat: f64, fallback_value: f64) -> f64 {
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
    // `partition_point(|p| p.0 <= beat)` gives the first point strictly after `beat`, so `idx - 1`
    // selects the latest breakpoint at or before `beat` (handling step jumps cleanly).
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

/// Computes weighted global correlation `R_global = 0.35*r1 + 0.45*r2 + 0.20*r3` and per-band
/// optimal-lag correlations between a decoded Master mono waveform and Arrangement clips + MIDI events.
pub fn compute_master_arrangement_correlation(
    master_mono: &[f64],
    master_sample_rate_hz: u32,
    tempo_map: &TempoAutomationMap,
    audio_clips: &[ArrangementAudioClip<'_>],
    midi_events: &[LocalMidiActivityEvent],
) -> Result<(f64, BandCorrelations), DspExtractorError> {
    compute_master_arrangement_correlation_with_master_automation(
        master_mono,
        master_sample_rate_hz,
        tempo_map,
        audio_clips,
        midi_events,
        1.0,
        &[],
    )
}

/// Defensive hard cap on arrangement correlation timeline length (1 hour) to prevent unbounded allocation.
const MAX_ARRANGEMENT_CORRELATION_SECONDS: f64 = 3600.0;

/// Dual linear-RMS and mastering-resilient log-RMS correlation outputs.
#[derive(Debug, Clone, PartialEq)]
pub struct DualCorrelationResult {
    pub linear_r_global: f64,
    pub linear_bands: BandCorrelations,
    pub log_rms_r_global: f64,
    pub log_rms_bands: BandCorrelations,
}

/// Computes `R_global` while also applying `MainTrack`/`MasterTrack` volume & automation envelopes.
pub fn compute_master_arrangement_correlation_with_master_automation(
    master_mono: &[f64],
    master_sample_rate_hz: u32,
    tempo_map: &TempoAutomationMap,
    audio_clips: &[ArrangementAudioClip<'_>],
    midi_events: &[LocalMidiActivityEvent],
    master_gain_linear: f64,
    master_volume_automation: &[(f64, f64)],
) -> Result<(f64, BandCorrelations), DspExtractorError> {
    let dual = compute_master_arrangement_correlations_dual(
        master_mono,
        master_sample_rate_hz,
        tempo_map,
        audio_clips,
        midi_events,
        master_gain_linear,
        master_volume_automation,
    )?;
    Ok((dual.linear_r_global, dual.linear_bands))
}

/// Computes mastering-resilient log-RMS correlation (`20 * log10(max(rms, 1e-4))`) across the 3 bands.
pub fn compute_master_arrangement_log_rms_correlation_with_master_automation(
    master_mono: &[f64],
    master_sample_rate_hz: u32,
    tempo_map: &TempoAutomationMap,
    audio_clips: &[ArrangementAudioClip<'_>],
    midi_events: &[LocalMidiActivityEvent],
    master_gain_linear: f64,
    master_volume_automation: &[(f64, f64)],
) -> Result<(f64, BandCorrelations), DspExtractorError> {
    let dual = compute_master_arrangement_correlations_dual(
        master_mono,
        master_sample_rate_hz,
        tempo_map,
        audio_clips,
        midi_events,
        master_gain_linear,
        master_volume_automation,
    )?;
    Ok((dual.log_rms_r_global, dual.log_rms_bands))
}

/// Computes both linear-RMS and log-RMS correlations in a single arrangement projection pass.
pub fn compute_master_arrangement_correlations_dual(
    master_mono: &[f64],
    master_sample_rate_hz: u32,
    tempo_map: &TempoAutomationMap,
    audio_clips: &[ArrangementAudioClip<'_>],
    midi_events: &[LocalMidiActivityEvent],
    master_gain_linear: f64,
    master_volume_automation: &[(f64, f64)],
) -> Result<DualCorrelationResult, DspExtractorError> {
    tempo_map.validate()?;
    if master_mono.is_empty() || master_sample_rate_hz == 0 {
        return Err(DspExtractorError::EmptyAudio);
    }

    let rate = f64::from(master_sample_rate_hz);
    #[allow(clippy::cast_precision_loss)]
    let master_duration_sec = (master_mono.len() as f64) / rate;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bin_frames = ((CORRELATION_GRID_STEP_SECONDS * rate).round() as usize).max(1);

    let m_band1 = compute_band_rms_grid(master_mono, rate, BAND_LOW_HZ, bin_frames);
    let m_band2 = compute_band_rms_grid(master_mono, rate, BAND_MID_HZ, bin_frames);
    let m_band3 = compute_band_rms_grid(master_mono, rate, BAND_HIGH_HZ, bin_frames);

    let first_arr_sec = earliest_arrangement_start_sec(tempo_map, audio_clips, midi_events)?;
    let arr_total_samples = compute_capped_arrangement_samples(
        master_mono.len(),
        master_duration_sec,
        first_arr_sec,
        rate,
        tempo_map,
        audio_clips,
        midi_events,
    )?;

    let mut arr_audio_sum = vec![0.0_f64; arr_total_samples];
    project_audio_clips_to_timeline(&mut arr_audio_sum, rate, tempo_map, audio_clips)?;
    apply_master_volume_automation(
        &mut arr_audio_sum,
        rate,
        tempo_map,
        master_gain_linear,
        master_volume_automation,
    )?;

    let mut a_band1 = compute_band_rms_grid(&arr_audio_sum, rate, BAND_LOW_HZ, bin_frames);
    let mut a_band2 = compute_band_rms_grid(&arr_audio_sum, rate, BAND_MID_HZ, bin_frames);
    let mut a_band3 = compute_band_rms_grid(&arr_audio_sum, rate, BAND_HIGH_HZ, bin_frames);

    project_midi_events_to_band_grids(
        &mut a_band1,
        &mut a_band2,
        &mut a_band3,
        tempo_map,
        midi_events,
        master_gain_linear,
        master_volume_automation,
    )?;

    let (linear_r_global, linear_bands) = search_best_lag_correlation(
        (&m_band1, &m_band2, &m_band3),
        (&a_band1, &a_band2, &a_band3),
        first_arr_sec,
    );

    let m_log1 = to_log_rms_grid(&m_band1);
    let m_log2 = to_log_rms_grid(&m_band2);
    let m_log3 = to_log_rms_grid(&m_band3);
    let a_log1 = to_log_rms_grid(&a_band1);
    let a_log2 = to_log_rms_grid(&a_band2);
    let a_log3 = to_log_rms_grid(&a_band3);

    let (log_rms_r_global, log_rms_bands) = search_best_lag_correlation(
        (&m_log1, &m_log2, &m_log3),
        (&a_log1, &a_log2, &a_log3),
        first_arr_sec,
    );

    Ok(DualCorrelationResult {
        linear_r_global,
        linear_bands,
        log_rms_r_global,
        log_rms_bands,
    })
}

pub(crate) fn to_log_rms_grid(grid: &[f64]) -> Vec<f64> {
    grid.iter()
        .map(|&rms| 20.0 * rms.max(1e-4).log10())
        .collect()
}

/// Computes a rhythmic/macro-envelope MIDI-onset-vs-Master correlation (`0.25 s` bins) for
/// zero-manipulation DAW projects without rendered audio stems (`Ok(None)` if `< 16` valid notes).
pub fn compute_midi_onset_master_correlation(
    master_mono: &[f64],
    master_sample_rate_hz: u32,
    tempo_map: &TempoAutomationMap,
    midi_events: &[LocalMidiActivityEvent],
) -> Result<Option<f64>, DspExtractorError> {
    tempo_map.validate()?;
    if master_mono.is_empty() || master_sample_rate_hz == 0 {
        return Err(DspExtractorError::EmptyAudio);
    }

    let valid_events: Vec<&LocalMidiActivityEvent> = midi_events
        .iter()
        .filter(|ev| ev.duration_beats > 0.0 && ev.track_volume_linear > 0.0 && ev.velocity > 0.0)
        .collect();
    if valid_events.len() < 16 {
        return Ok(None);
    }

    let rate = f64::from(master_sample_rate_hz);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bin_frames = ((CORRELATION_GRID_STEP_SECONDS * rate).round() as usize).max(1);
    let master_rms = compute_broadband_rms_grid(master_mono, bin_frames);
    if master_rms.len() < 8 {
        return Ok(None);
    }

    let mut master_onset = Vec::with_capacity(master_rms.len());
    for (idx, &rms) in master_rms.iter().enumerate() {
        let prev = if idx == 0 { rms } else { master_rms[idx - 1] };
        master_onset.push((rms - prev).max(0.0) + 0.35 * rms);
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let max_bins =
        (MAX_ARRANGEMENT_CORRELATION_SECONDS / CORRELATION_GRID_STEP_SECONDS).round() as usize;
    let mut earliest_sec = f64::INFINITY;
    let mut max_bin = master_rms.len();
    let mut event_bins = Vec::with_capacity(valid_events.len());
    for ev in &valid_events {
        let start_sec = beats_to_seconds(tempo_map, ev.start_beat.max(0.0))?;
        earliest_sec = earliest_sec.min(start_sec);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let bin = (start_sec / CORRELATION_GRID_STEP_SECONDS).floor() as usize;
        if bin < max_bins {
            max_bin = max_bin.max(bin + 2);
            let amp = (ev.velocity / 127.0).clamp(0.0, 1.0) * ev.track_volume_linear;
            event_bins.push((bin, amp));
        }
    }
    if event_bins.is_empty() {
        return Ok(None);
    }

    let arr_len = max_bin.min(max_bins).max(master_onset.len());
    let mut arr_onset = vec![0.0_f64; arr_len];
    for (bin, amp) in event_bins {
        if bin < arr_onset.len() {
            arr_onset[bin] += amp;
            if bin + 1 < arr_onset.len() {
                arr_onset[bin + 1] += 0.35 * amp;
            }
        }
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let max_lag_bins = (MAX_LAG_SEARCH_SECONDS / CORRELATION_GRID_STEP_SECONDS).round() as isize;
    let min_overlap = (master_onset.len().min(arr_onset.len()) / 2).max(4);
    let mut lag_candidates: Vec<isize> = (-max_lag_bins..=max_lag_bins).collect();
    if earliest_sec.is_finite() && earliest_sec > 2.0 {
        #[allow(clippy::cast_possible_truncation)]
        let center_lag = -((earliest_sec / CORRELATION_GRID_STEP_SECONDS).round() as isize);
        for lag in (center_lag - max_lag_bins)..=(center_lag + max_lag_bins) {
            if !(-max_lag_bins..=max_lag_bins).contains(&lag) {
                lag_candidates.push(lag);
            }
        }
    }

    let mut best_r = f64::NEG_INFINITY;
    for lag in lag_candidates {
        if let Some(r) = pearson_shifted(&master_onset, &arr_onset, lag, min_overlap)
            && r > best_r
        {
            best_r = r;
        }
    }
    if !best_r.is_finite() {
        return Ok(Some(0.0));
    }
    Ok(Some(best_r.clamp(-1.0, 1.0)))
}

fn compute_broadband_rms_grid(mono: &[f64], bin_frames: usize) -> Vec<f64> {
    let num_bins = mono.len().div_ceil(bin_frames);
    let mut grid = Vec::with_capacity(num_bins);
    for chunk in mono.chunks(bin_frames) {
        #[allow(clippy::cast_precision_loss)]
        let len_f = chunk.len() as f64;
        let rms = (chunk.iter().map(|&s| s * s).sum::<f64>() / len_f).sqrt();
        grid.push(rms);
    }
    grid
}

fn compute_capped_arrangement_samples(
    master_len: usize,
    master_duration_sec: f64,
    first_arr_sec: f64,
    rate: f64,
    tempo_map: &TempoAutomationMap,
    audio_clips: &[ArrangementAudioClip<'_>],
    midi_events: &[LocalMidiActivityEvent],
) -> Result<usize, DspExtractorError> {
    let arr_duration_sec = compute_arrangement_duration_seconds(
        master_duration_sec,
        tempo_map,
        audio_clips,
        midi_events,
    )?;
    let max_needed_sec =
        (first_arr_sec.clamp(0.0, 1800.0) + master_duration_sec + MAX_LAG_SEARCH_SECONDS + 10.0)
            .max(master_duration_sec + 30.0)
            .min(MAX_ARRANGEMENT_CORRELATION_SECONDS);
    let capped_arr_duration_sec = arr_duration_sec.min(max_needed_sec);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Ok(((capped_arr_duration_sec * rate).ceil() as usize).max(master_len))
}

pub(crate) fn search_best_lag_correlation(
    master_bands: (&[f64], &[f64], &[f64]),
    arr_bands: (&[f64], &[f64], &[f64]),
    first_arr_sec: f64,
) -> (f64, BandCorrelations) {
    search_best_lag_correlation_with_step(
        master_bands,
        arr_bands,
        first_arr_sec,
        CORRELATION_GRID_STEP_SECONDS,
    )
}

pub(crate) fn search_best_lag_correlation_with_step(
    master_bands: (&[f64], &[f64], &[f64]),
    arr_bands: (&[f64], &[f64], &[f64]),
    first_arr_sec: f64,
    grid_step_sec: f64,
) -> (f64, BandCorrelations) {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let max_lag_bins = (MAX_LAG_SEARCH_SECONDS / grid_step_sec).round() as isize;
    let master_len = master_bands.0.len();
    let arr_len = arr_bands.0.len();
    let min_overlap = (master_len.min(arr_len) / 2).max(4);

    let mut lag_candidates: Vec<isize> = (-max_lag_bins..=max_lag_bins).collect();
    if first_arr_sec > 2.0 {
        #[allow(clippy::cast_possible_truncation)]
        let center_lag = -((first_arr_sec / grid_step_sec).round() as isize);
        for lag in (center_lag - max_lag_bins)..=(center_lag + max_lag_bins) {
            if !(-max_lag_bins..=max_lag_bins).contains(&lag) {
                lag_candidates.push(lag);
            }
        }
    }

    let mut best_global = f64::NEG_INFINITY;
    let mut best_r1 = 0.0;
    let mut best_r2 = 0.0;
    let mut best_r3 = 0.0;
    let mut best_lag_bins = 0_isize;

    for lag in lag_candidates {
        let Some((r1, r2, r3)) = evaluate_lag(master_bands, arr_bands, lag, min_overlap) else {
            continue;
        };
        let r_global = WEIGHT_LOW * r1 + WEIGHT_MID * r2 + WEIGHT_HIGH * r3;
        if r_global > best_global {
            best_global = r_global;
            best_r1 = r1;
            best_r2 = r2;
            best_r3 = r3;
            best_lag_bins = lag;
        }
    }

    if !best_global.is_finite() {
        best_global = 0.0;
        best_r1 = 0.0;
        best_r2 = 0.0;
        best_r3 = 0.0;
        best_lag_bins = 0;
    }

    #[allow(clippy::cast_precision_loss)]
    let optimal_lag_seconds = (best_lag_bins as f64) * grid_step_sec;
    (
        best_global.clamp(-1.0, 1.0),
        BandCorrelations {
            band1_low_20_150hz: best_r1.clamp(-1.0, 1.0),
            band2_mid_150_4000hz: best_r2.clamp(-1.0, 1.0),
            band3_high_4000_16000hz: best_r3.clamp(-1.0, 1.0),
            optimal_lag_seconds,
        },
    )
}

pub(crate) fn compute_band_rms_grid(
    mono: &[f64],
    sample_rate_hz: f64,
    band_hz: (f64, f64),
    bin_frames: usize,
) -> Vec<f64> {
    let filtered = zero_phase_butterworth_bandpass(mono, band_hz.0, band_hz.1, sample_rate_hz);
    let num_bins = filtered.len().div_ceil(bin_frames);
    let mut grid = Vec::with_capacity(num_bins);
    for chunk in filtered.chunks(bin_frames) {
        #[allow(clippy::cast_precision_loss)]
        let len_f = chunk.len() as f64;
        let rms = (chunk.iter().map(|&s| s * s).sum::<f64>() / len_f).sqrt();
        grid.push(rms);
    }
    grid
}

fn earliest_arrangement_start_sec(
    tempo_map: &TempoAutomationMap,
    audio_clips: &[ArrangementAudioClip<'_>],
    midi_events: &[LocalMidiActivityEvent],
) -> Result<f64, DspExtractorError> {
    let mut earliest_beat = f64::INFINITY;
    for clip in audio_clips {
        if !clip.mono_samples.is_empty()
            && clip.track_gain_linear > 0.0
            && clip.end_beat > clip.start_beat
        {
            earliest_beat = earliest_beat.min(clip.start_beat.max(0.0));
        }
    }
    for ev in midi_events {
        if ev.duration_beats > 0.0 && ev.track_volume_linear > 0.0 && ev.velocity > 0.0 {
            earliest_beat = earliest_beat.min(ev.start_beat.max(0.0));
        }
    }
    if !earliest_beat.is_finite() {
        return Ok(0.0);
    }
    beats_to_seconds(tempo_map, earliest_beat)
}

fn compute_arrangement_duration_seconds(
    master_duration_sec: f64,
    tempo_map: &TempoAutomationMap,
    audio_clips: &[ArrangementAudioClip<'_>],
    midi_events: &[LocalMidiActivityEvent],
) -> Result<f64, DspExtractorError> {
    let mut max_sec = master_duration_sec;
    for clip in audio_clips {
        let end_sec = beats_to_seconds(tempo_map, clip.end_beat.max(clip.start_beat))?;
        max_sec = max_sec.max(end_sec);
    }
    for ev in midi_events {
        let end_sec = beats_to_seconds(tempo_map, (ev.start_beat + ev.duration_beats).max(0.0))?;
        max_sec = max_sec.max(end_sec);
    }
    Ok(max_sec)
}

fn project_audio_clips_to_timeline(
    out_buf: &mut [f64],
    target_rate_hz: f64,
    tempo_map: &TempoAutomationMap,
    audio_clips: &[ArrangementAudioClip<'_>],
) -> Result<(), DspExtractorError> {
    for clip in audio_clips {
        project_single_clip_to_timeline(out_buf, target_rate_hz, tempo_map, clip)?;
    }
    Ok(())
}

fn apply_master_volume_automation(
    arr_audio_sum: &mut [f64],
    rate: f64,
    tempo_map: &TempoAutomationMap,
    master_gain_linear: f64,
    master_volume_automation: &[(f64, f64)],
) -> Result<(), DspExtractorError> {
    const BLOCK: usize = 64;
    if master_volume_automation.is_empty() && (master_gain_linear - 1.0).abs() <= 1e-9 {
        return Ok(());
    }
    if master_volume_automation.is_empty() {
        let g = master_gain_linear.max(0.0);
        for s in arr_audio_sum {
            *s *= g;
        }
        return Ok(());
    }
    for (block_idx, chunk) in arr_audio_sum.chunks_mut(BLOCK).enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let mid_sec = ((block_idx * BLOCK + chunk.len() / 2) as f64) / rate;
        let beat = seconds_to_beats(tempo_map, mid_sec)?;
        let g =
            eval_automation_envelope(master_volume_automation, beat, master_gain_linear).max(0.0);
        for s in chunk {
            *s *= g;
        }
    }
    Ok(())
}

pub(crate) fn project_single_clip_to_timeline(
    out_buf: &mut [f64],
    target_rate_hz: f64,
    tempo_map: &TempoAutomationMap,
    clip: &ArrangementAudioClip<'_>,
) -> Result<(), DspExtractorError> {
    if clip.mono_samples.is_empty()
        || clip.sample_rate_hz == 0
        || (clip.track_gain_linear <= 0.0 && clip.volume_automation.is_empty())
        || clip.end_beat <= clip.start_beat
    {
        return Ok(());
    }
    let start_sec = beats_to_seconds(tempo_map, clip.start_beat.max(0.0))?;
    let end_sec = beats_to_seconds(tempo_map, clip.end_beat)?;
    if end_sec <= start_sec {
        return Ok(());
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let start_idx = ((start_sec * target_rate_hz).round() as usize).min(out_buf.len());
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let end_idx = ((end_sec * target_rate_hz).round() as usize).min(out_buf.len());
    if end_idx <= start_idx {
        return Ok(());
    }

    let clip_rate = f64::from(clip.sample_rate_hz);
    let clip_span_sec = end_sec - start_sec;
    let beat_span = clip.end_beat - clip.start_beat;

    let loop_len_beats = clip.loop_end_beat - clip.loop_start_beat;
    let is_looped = clip.loop_on && loop_len_beats > 1e-6;
    let safe_bpm = tempo_map.initial_bpm.max(1.0);

    for (slot_idx, out_slot) in out_buf[start_idx..end_idx].iter_mut().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let local_sec = (slot_idx as f64) / target_rate_hz;
        let frac = (local_sec / clip_span_sec).clamp(0.0, 1.0);
        let rel_beat = frac * beat_span;

        let source_sec = if clip.is_warped {
            let effective_beat = if is_looped {
                let phase = (rel_beat - clip.start_relative_beat).rem_euclid(loop_len_beats);
                clip.loop_start_beat + phase
            } else {
                clip.loop_start_beat + rel_beat
            };
            if clip.warp_markers.is_empty() {
                (effective_beat * 60.0 / safe_bpm) + clip.sample_offset_seconds
            } else {
                warp_beat_to_seconds(clip.warp_markers, effective_beat, tempo_map.initial_bpm)
                    + clip.sample_offset_seconds
            }
        } else if is_looped {
            let phase_sec = (local_sec - clip.start_relative_beat).rem_euclid(loop_len_beats);
            clip.loop_start_beat + phase_sec + clip.sample_offset_seconds
        } else {
            clip.loop_start_beat + local_sec + clip.sample_offset_seconds
        };

        if source_sec < 0.0 {
            continue;
        }
        let src_pos = source_sec * clip_rate;
        if let Some(interpolated) = linear_sample_at(clip.mono_samples, src_pos) {
            let gain = eval_automation_envelope(
                clip.volume_automation,
                clip.start_beat + rel_beat,
                clip.track_gain_linear,
            )
            .max(0.0);
            *out_slot += interpolated * gain;
        }
    }
    Ok(())
}

fn linear_sample_at(samples: &[f64], pos: f64) -> Option<f64> {
    if pos < 0.0 {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let lo = pos.floor() as usize;
    if lo >= samples.len() {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let frac = pos - (lo as f64);
    let hi = (lo + 1).min(samples.len() - 1);
    Some(samples[lo] * (1.0 - frac) + samples[hi] * frac)
}

fn project_midi_events_to_band_grids(
    band1: &mut [f64],
    band2: &mut [f64],
    band3: &mut [f64],
    tempo_map: &TempoAutomationMap,
    midi_events: &[LocalMidiActivityEvent],
    master_gain_linear: f64,
    master_volume_automation: &[(f64, f64)],
) -> Result<(), DspExtractorError> {
    for ev in midi_events {
        if ev.duration_beats <= 0.0 || ev.track_volume_linear <= 0.0 || ev.velocity <= 0.0 {
            continue;
        }
        let start_sec = beats_to_seconds(tempo_map, ev.start_beat.max(0.0))?;
        let end_sec = beats_to_seconds(tempo_map, (ev.start_beat + ev.duration_beats).max(0.0))?;
        if end_sec <= start_sec {
            continue;
        }

        let norm_vel = (ev.velocity / 127.0).clamp(0.0, 1.0);
        let amp = norm_vel * ev.track_volume_linear;
        let (w1, w2, w3) = midi_note_band_weights(ev.midi_note);

        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let start_bin = (start_sec / CORRELATION_GRID_STEP_SECONDS).floor() as usize;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let end_bin =
            ((end_sec / CORRELATION_GRID_STEP_SECONDS).ceil() as usize).max(start_bin + 1);

        for bin in start_bin..end_bin.min(band1.len()) {
            #[allow(clippy::cast_precision_loss)]
            let dt_sec = ((bin - start_bin) as f64) * CORRELATION_GRID_STEP_SECONDS;
            #[allow(clippy::cast_precision_loss)]
            let bin_sec = ((bin as f64) + 0.5) * CORRELATION_GRID_STEP_SECONDS;
            let bin_beat = seconds_to_beats(tempo_map, bin_sec)?;
            let master_gain =
                eval_automation_envelope(master_volume_automation, bin_beat, master_gain_linear)
                    .max(0.0);
            let env = (-dt_sec / 0.45).exp().max(0.20);
            let weighted = amp * env * master_gain;
            band1[bin] += weighted * w1;
            band2[bin] += weighted * w2;
            band3[bin] += weighted * w3;
        }
    }
    Ok(())
}

fn midi_note_band_weights(midi_note: u8) -> (f64, f64, f64) {
    let freq_hz = 440.0 * 2.0_f64.powf((f64::from(midi_note) - 69.0) / 12.0);
    if freq_hz < 150.0 {
        (0.75, 0.25, 0.05)
    } else if freq_hz < 4000.0 {
        (0.10, 0.75, 0.25)
    } else {
        (0.02, 0.25, 0.85)
    }
}

fn evaluate_lag(
    master: (&[f64], &[f64], &[f64]),
    arr: (&[f64], &[f64], &[f64]),
    lag_bins: isize,
    min_overlap: usize,
) -> Option<(f64, f64, f64)> {
    let r1 = pearson_shifted(master.0, arr.0, lag_bins, min_overlap)?;
    let r2 = pearson_shifted(master.1, arr.1, lag_bins, min_overlap)?;
    let r3 = pearson_shifted(master.2, arr.2, lag_bins, min_overlap)?;
    Some((r1, r2, r3))
}

fn pearson_shifted(
    master: &[f64],
    arr: &[f64],
    lag_bins: isize,
    min_overlap: usize,
) -> Option<f64> {
    // lag_bins > 0 aligns master[i + lag] with arr[i] (leading silence in Master).
    let (m_start, a_start) = if lag_bins >= 0 {
        #[allow(clippy::cast_sign_loss)]
        (lag_bins as usize, 0_usize)
    } else {
        #[allow(clippy::cast_sign_loss)]
        (0_usize, (-lag_bins) as usize)
    };

    if m_start >= master.len() || a_start >= arr.len() {
        return None;
    }
    let overlap = (master.len() - m_start).min(arr.len() - a_start);
    if overlap < min_overlap {
        return None;
    }

    let m_slice = &master[m_start..m_start + overlap];
    let a_slice = &arr[a_start..a_start + overlap];

    #[allow(clippy::cast_precision_loss)]
    let n = overlap as f64;
    let mean_m = m_slice.iter().sum::<f64>() / n;
    let mean_a = a_slice.iter().sum::<f64>() / n;

    let mut num = 0.0_f64;
    let mut sum_sq_m = 0.0_f64;
    let mut sum_sq_a = 0.0_f64;
    for (&m, &a) in m_slice.iter().zip(a_slice.iter()) {
        let dm = m - mean_m;
        let da = a - mean_a;
        num += dm * da;
        sum_sq_m += dm * dm;
        sum_sq_a += da * da;
    }

    let denom = (sum_sq_m * sum_sq_a).sqrt();
    if denom <= 1e-18 {
        Some(0.0)
    } else {
        Some((num / denom).clamp(-1.0, 1.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensic_types::TempoPoint;

    #[test]
    fn correlation_caps_extreme_clip_span_and_handles_negative_tempo_sentinel() {
        let rate = 8000_u32;
        let master = vec![0.1_f64; 8000 * 4];
        let clip_samples = vec![0.1_f64; 8000 * 2];
        let tempo_map = TempoAutomationMap {
            initial_bpm: 78.5,
            points: vec![
                TempoPoint {
                    beat: -63_072_000.0,
                    bpm: 78.5,
                },
                TempoPoint {
                    beat: 1_000_000.0,
                    bpm: 78.5,
                },
            ],
        };
        let clips = [ArrangementAudioClip {
            mono_samples: &clip_samples,
            sample_rate_hz: rate,
            start_beat: 0.0,
            end_beat: 200_000.0,
            sample_offset_seconds: 0.0,
            track_gain_linear: 1.0,
            volume_automation: &[],
            warp_markers: &[],
            is_warped: true,
            loop_on: true,
            loop_start_beat: 0.0,
            loop_end_beat: 4.0,
            start_relative_beat: 0.0,
        }];
        let res = compute_master_arrangement_correlation(&master, rate, &tempo_map, &clips, &[]);
        assert!(
            res.is_ok(),
            "extreme arrangement span must stay bounded without OOM: {:?}",
            res.err()
        );
    }

    #[test]
    fn log_rms_correlation_resists_brickwall_limiting_and_rejects_unrelated_audio() {
        use std::f64::consts::PI;

        let rate = 16_000_u32;
        let dur_sec = 20.0_f64;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let total = (dur_sec * f64::from(rate)) as usize;
        let mut stem = vec![0.0_f64; total];
        let mut master = vec![0.0_f64; total];
        let mut unrelated = vec![0.0_f64; total];

        let mut rng = 0x9E37_79B9_7F4A_7C15_u64;
        let num_secs = 20_usize;
        let mut unrelated_gates = Vec::with_capacity(num_secs * 2);
        for _ in 0..(num_secs * 2) {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            unrelated_gates.push(if rng % 3 == 0 { 0.9 } else { 0.03 });
        }

        for i in 0..total {
            #[allow(clippy::cast_precision_loss)]
            let t = (i as f64) / f64::from(rate);
            let sec_bucket = i / (rate as usize);
            // Dynamic arrangement envelope with drops and bursts spanning 60..6000 Hz.
            let env = if sec_bucket % 4 == 1 {
                0.08
            } else if sec_bucket % 4 == 3 {
                0.95
            } else {
                0.35
            };
            let raw = env
                * (0.5 * (2.0 * PI * 80.0 * t).sin()
                    + 0.4 * (2.0 * PI * 900.0 * t).sin()
                    + 0.3 * (2.0 * PI * 5500.0 * t).sin());
            stem[i] = raw;
            // Heavy mastering saturation/limiting compresses dynamic range strongly.
            master[i] = (raw * 8.0).tanh();
            // Aperiodic unrelated audio (independent PRNG gate sequence across 0.5 s blocks).
            let u_idx = (i / (rate as usize / 2)).min(unrelated_gates.len() - 1);
            unrelated[i] = unrelated_gates[u_idx] * (2.0 * PI * 440.0 * t).sin();
        }

        let tempo_map = TempoAutomationMap {
            initial_bpm: 120.0,
            points: Vec::new(),
        };
        let clips = [ArrangementAudioClip {
            mono_samples: &stem,
            sample_rate_hz: rate,
            start_beat: 0.0,
            end_beat: 40.0,
            sample_offset_seconds: 0.0,
            track_gain_linear: 1.0,
            volume_automation: &[],
            warp_markers: &[],
            is_warped: false,
            loop_on: false,
            loop_start_beat: 0.0,
            loop_end_beat: 0.0,
            start_relative_beat: 0.0,
        }];
        let dual_ok = compute_master_arrangement_correlations_dual(
            &master,
            rate,
            &tempo_map,
            &clips,
            &[],
            1.0,
            &[],
        )
        .expect("dual correlation");
        assert!(
            dual_ok.log_rms_r_global >= 0.88,
            "expected high log-RMS correlation under brickwall limiting, got {}",
            dual_ok.log_rms_r_global
        );

        let dual_bad = compute_master_arrangement_correlations_dual(
            &unrelated,
            rate,
            &tempo_map,
            &clips,
            &[],
            1.0,
            &[],
        )
        .expect("dual unrelated");
        assert!(
            dual_bad.log_rms_r_global < 0.25,
            "expected low log-RMS correlation on unrelated audio, got {}",
            dual_bad.log_rms_r_global
        );
    }

    #[test]
    fn midi_onset_correlation_matches_aligned_rhythm_and_rejects_unrelated_audio() {
        use std::f64::consts::PI;

        let rate = 16_000_u32;
        let dur_sec = 48.0_f64;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let total = (dur_sec * f64::from(rate)) as usize;
        let tempo_map = TempoAutomationMap {
            initial_bpm: 120.0,
            points: Vec::new(),
        };

        let mut events = Vec::new();
        let mut master = vec![0.0_f64; total];
        let mut swapped = vec![0.0_f64; total];
        // Place >=16 master/MIDI events in beats 0..22 (0..11 s) and swapped hits in beats 68..92 (34..46 s)
        // so that even under ±15 s lag search (34 - 15 = 19 s > 11 s), macro sections never overlap.
        for beat_idx in 0..22_u32 {
            let b = f64::from(beat_idx);
            let strong = beat_idx % 4 != 3 || beat_idx < 4;
            if strong {
                events.push(LocalMidiActivityEvent {
                    track_index: 0,
                    start_beat: b,
                    duration_beats: 0.25,
                    velocity: 118.0,
                    midi_note: 36,
                    track_volume_linear: 1.0,
                });
                let t0 = (beat_idx as usize) * (rate as usize) / 2;
                let t1 = (t0 + (rate as usize / 6)).min(total);
                for (k, slot) in master[t0..t1].iter_mut().enumerate() {
                    #[allow(clippy::cast_precision_loss)]
                    let t = (k as f64) / f64::from(rate);
                    *slot = (2.0 * PI * 90.0 * t).sin() * (-t * 18.0).exp();
                }
            }
        }
        for beat_idx in 68..92_u32 {
            if beat_idx % 3 != 1 {
                let t0 = (beat_idx as usize) * (rate as usize) / 2;
                let s1 = (t0 + (rate as usize / 6)).min(total);
                for (k, slot) in swapped[t0..s1].iter_mut().enumerate() {
                    #[allow(clippy::cast_precision_loss)]
                    let t = (k as f64) / f64::from(rate);
                    *slot = (2.0 * PI * 90.0 * t).sin() * (-t * 18.0).exp();
                }
            }
        }

        let r_ok = compute_midi_onset_master_correlation(&master, rate, &tempo_map, &events)
            .expect("midi onset ok")
            .expect("some onset");
        assert!(
            r_ok >= 0.75,
            "expected aligned MIDI onset >= 0.75, got {r_ok}"
        );

        let r_bad = compute_midi_onset_master_correlation(&swapped, rate, &tempo_map, &events)
            .expect("midi onset swapped")
            .expect("some onset");
        assert!(
            r_bad < 0.25,
            "expected swapped master onset < 0.25, got {r_bad}"
        );
    }
}
