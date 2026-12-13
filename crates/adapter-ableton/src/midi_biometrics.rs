//! Streaming MIDI micro-biometrics accumulator (`Velocity`, `OffVelocity`, `VelocityDeviation`, `MPE`).

use forensic_types::{LocalMidiActivityEvent, MidiBiometricsAggregate};
use std::collections::HashSet;

#[derive(Debug, Default)]
struct OnlineStats {
    count: u64,
    sum: f64,
    sum_sq: f64,
}

impl OnlineStats {
    fn push(&mut self, value: f64) {
        self.count = self.count.saturating_add(1);
        self.sum += value;
        self.sum_sq += value * value;
    }

    fn mean(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.sum / u64_to_f64(self.count)
        }
    }

    fn std_dev(&self) -> f64 {
        if self.count == 0 {
            return 0.0;
        }
        let n = u64_to_f64(self.count);
        let mean = self.sum / n;
        let variance = (self.sum_sq / n - mean * mean).max(0.0);
        variance.sqrt()
    }
}

#[allow(clippy::cast_precision_loss)]
const fn u64_to_f64(v: u64) -> f64 {
    v as f64
}

const MAX_LOCAL_MIDI_EVENTS: usize = 100_000;

/// Raw MIDI note event parsed from an active Ableton `<MidiClip>`.
#[derive(Debug, Clone)]
pub struct ParsedMidiNote {
    pub track_index: u32,
    pub track_volume_linear: f64,
    pub clip_start_beat: f64,
    pub clip_end_beat: f64,
    pub loop_start_beat: f64,
    pub loop_end_beat: f64,
    pub loop_on: bool,
    pub start_relative_beat: f64,
    pub note_time_beat: f64,
    pub duration_beats: f64,
    pub midi_note: u8,
    pub velocity: f64,
    pub off_velocity: f64,
    pub velocity_deviation: f64,
    pub is_enabled: bool,
}

/// Accumulates statistical micro-biometrics without ever leaking individual notes to the digest.
#[derive(Debug, Default)]
pub struct MidiBiometricsAccumulator {
    total_enabled_notes: u64,
    disabled_notes_count: u64,
    out_of_loop_residual_notes_count: u64,
    mpe_expression_events_count: u64,
    velocity_stats: OnlineStats,
    off_velocity_stats: OnlineStats,
    velocity_dev_stats: OnlineStats,
    nonzero_velocity_dev_count: u64,
    unique_velocities: HashSet<u32>,
    micro_timing_stats: OnlineStats,
    grid_snapped_notes_count: u64,
    timed_offsets: Vec<(f64, f64)>,
    local_events: Vec<LocalMidiActivityEvent>,
}

impl MidiBiometricsAccumulator {
    /// Creates an empty biometrics accumulator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a parsed MIDI note from an active track's clip and emits local activity.
    pub fn record_note(&mut self, note: &ParsedMidiNote) {
        self.record_note_with_activity(note, true);
    }

    /// Records a parsed MIDI note for human biometrics, optionally suppressing synthetic
    /// timeline activity events (used when the hosting MIDI track is frozen into PCM stems).
    pub fn record_note_with_activity(&mut self, note: &ParsedMidiNote, emit_activity: bool) {
        if !note.is_enabled {
            self.disabled_notes_count = self.disabled_notes_count.saturating_add(1);
            return;
        }

        let has_valid_loop = note.loop_end_beat > note.loop_start_beat;
        if has_valid_loop
            && (note.note_time_beat < note.loop_start_beat
                || note.note_time_beat >= note.loop_end_beat)
        {
            self.out_of_loop_residual_notes_count =
                self.out_of_loop_residual_notes_count.saturating_add(1);
            return;
        }

        self.total_enabled_notes = self.total_enabled_notes.saturating_add(1);
        self.velocity_stats.push(note.velocity);
        self.off_velocity_stats.push(note.off_velocity);
        self.velocity_dev_stats.push(note.velocity_deviation);
        if note.velocity_deviation.abs() > 1e-6 {
            self.nonzero_velocity_dev_count = self.nonzero_velocity_dev_count.saturating_add(1);
        }

        let quantized_vel = note.velocity.round().clamp(0.0, 127.0);
        let bucket = format!("{quantized_vel:.0}").parse::<u32>().unwrap_or(0);
        self.unique_velocities.insert(bucket);

        // Micro-timing offset relative to the nearest 1/16th-note grid line (0.25 beats).
        let grid_step = 0.25_f64;
        let nearest = (note.note_time_beat / grid_step).round() * grid_step;
        let signed_offset = note.note_time_beat - nearest;
        if signed_offset.abs() <= 1e-4 {
            self.grid_snapped_notes_count = self.grid_snapped_notes_count.saturating_add(1);
        }
        self.micro_timing_stats.push(signed_offset.abs());

        let abs_start =
            (note.clip_start_beat + (note.note_time_beat - note.loop_start_beat)).max(0.0);
        self.timed_offsets.push((abs_start, signed_offset));
        if emit_activity {
            self.push_unrolled_local_events(note);
        }
    }

    fn push_unrolled_local_events(&mut self, note: &ParsedMidiNote) {
        if self.local_events.len() >= MAX_LOCAL_MIDI_EVENTS {
            return;
        }
        let clip_len = (note.clip_end_beat - note.clip_start_beat).max(0.0);
        let loop_len = (note.loop_end_beat - note.loop_start_beat).max(0.0);
        if note.loop_on && loop_len > 1e-6 && clip_len > 1e-6 {
            let mut offset = note.note_time_beat - note.loop_start_beat - note.start_relative_beat;
            if offset < 0.0 {
                let wraps = (-offset / loop_len).ceil();
                offset += wraps * loop_len;
            }
            while offset < clip_len && self.local_events.len() < MAX_LOCAL_MIDI_EVENTS {
                let start_beat = (note.clip_start_beat + offset).max(0.0);
                let dur = note.duration_beats.min(clip_len - offset).max(0.0);
                if dur > 0.0 {
                    self.local_events.push(LocalMidiActivityEvent {
                        track_index: note.track_index,
                        start_beat,
                        duration_beats: dur,
                        midi_note: note.midi_note,
                        velocity: note.velocity.clamp(0.0, 127.0),
                        track_volume_linear: note.track_volume_linear.max(0.0),
                    });
                }
                offset += loop_len;
            }
        } else {
            let abs_start = (note.clip_start_beat
                + (note.note_time_beat - note.loop_start_beat - note.start_relative_beat))
                .max(0.0);
            self.local_events.push(LocalMidiActivityEvent {
                track_index: note.track_index,
                start_beat: abs_start,
                duration_beats: note.duration_beats.max(0.0),
                midi_note: note.midi_note,
                velocity: note.velocity.clamp(0.0, 127.0),
                track_volume_linear: note.track_volume_linear.max(0.0),
            });
        }
    }

    /// Records `MPE` expression events extracted from `<PerNoteEventList>`.
    pub fn record_mpe_events(&mut self, count: u64) {
        self.mpe_expression_events_count = self.mpe_expression_events_count.saturating_add(count);
    }

    /// Consumes the accumulator into aggregated biometrics and local RAM activity events.
    #[must_use]
    pub fn finalize(mut self) -> (MidiBiometricsAggregate, Vec<LocalMidiActivityEvent>) {
        let nonzero_ratio = if self.total_enabled_notes == 0 {
            0.0
        } else {
            u64_to_f64(self.nonzero_velocity_dev_count) / u64_to_f64(self.total_enabled_notes)
        };
        let unique_levels = u32::try_from(self.unique_velocities.len()).unwrap_or(u32::MAX);
        self.timed_offsets.sort_by(|a, b| a.0.total_cmp(&b.0));
        let micro_timing_lag1_autocorr = compute_lag1_autocorrelation(&self.timed_offsets);
        let grid_snapped_note_ratio = if self.total_enabled_notes == 0 {
            0.0
        } else {
            u64_to_f64(self.grid_snapped_notes_count) / u64_to_f64(self.total_enabled_notes)
        };

        let aggregate = MidiBiometricsAggregate {
            total_enabled_notes: self.total_enabled_notes,
            disabled_notes_count: self.disabled_notes_count,
            out_of_loop_residual_notes_count: self.out_of_loop_residual_notes_count,
            mpe_expression_events_count: self.mpe_expression_events_count,
            velocity_mean: self.velocity_stats.mean(),
            velocity_std_dev: self.velocity_stats.std_dev(),
            off_velocity_mean: self.off_velocity_stats.mean(),
            off_velocity_std_dev: self.off_velocity_stats.std_dev(),
            velocity_deviation_mean: self.velocity_dev_stats.mean(),
            velocity_deviation_nonzero_ratio: nonzero_ratio,
            unique_velocity_levels: unique_levels,
            micro_timing_std_beats: self.micro_timing_stats.std_dev(),
            micro_timing_lag1_autocorr,
            grid_snapped_note_ratio,
        };
        (aggregate, self.local_events)
    }
}

fn compute_lag1_autocorrelation(timed_offsets: &[(f64, f64)]) -> f64 {
    if timed_offsets.len() < 4 {
        return 0.0;
    }
    let pairs = timed_offsets.len() - 1;
    let n = u64_to_f64(u64::try_from(pairs).unwrap_or(0));
    if n <= 0.0 {
        return 0.0;
    }
    let mean_x = timed_offsets[..pairs].iter().map(|p| p.1).sum::<f64>() / n;
    let mean_y = timed_offsets[1..].iter().map(|p| p.1).sum::<f64>() / n;
    let mut num = 0.0_f64;
    let mut ss_x = 0.0_f64;
    let mut ss_y = 0.0_f64;
    for (x, y) in timed_offsets[..pairs].iter().zip(timed_offsets[1..].iter()) {
        let dx = x.1 - mean_x;
        let dy = y.1 - mean_y;
        num += dx * dy;
        ss_x += dx * dx;
        ss_y += dy * dy;
    }
    let denom = (ss_x * ss_y).sqrt();
    if denom <= 1e-18 {
        0.0
    } else {
        (num / denom).clamp(-1.0, 1.0)
    }
}
