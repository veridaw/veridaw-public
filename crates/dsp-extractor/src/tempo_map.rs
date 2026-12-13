use forensic_types::{TempoAutomationMap, WarpMarkerPoint};

use crate::error::DspExtractorError;

/// Numerically integrates `60.0 / BPM(u)` via composite trapezoidal quadrature over `TempoAutomationMap`
/// to map a continuous Ableton Live `target_beat >= 0.0` into exact timeline seconds.
pub fn beats_to_seconds(
    tempo_map: &TempoAutomationMap,
    target_beat: f64,
) -> Result<f64, DspExtractorError> {
    tempo_map.validate()?;
    if !target_beat.is_finite() || target_beat < 0.0 {
        return Err(DspExtractorError::InvalidTempoMap(format!(
            "target beat must be finite and non-negative, got {target_beat}"
        )));
    }
    if target_beat == 0.0 {
        return Ok(0.0);
    }

    let points = &tempo_map.points;
    if points.is_empty() {
        return Ok(target_beat * 60.0 / tempo_map.initial_bpm);
    }

    let mut elapsed_sec = 0.0_f64;
    let mut cursor_beat = 0.0_f64;

    let first_non_neg_idx = points.partition_point(|pt| pt.beat < 0.0);
    let (effective_initial_bpm, crosses_zero_ramp) = if first_non_neg_idx > 0 {
        let last_neg = &points[first_non_neg_idx - 1];
        if last_neg.beat > -1000.0 {
            if let Some(first_non_neg) = points.get(first_non_neg_idx) {
                if first_non_neg.beat > 0.0 {
                    let frac = (0.0 - last_neg.beat) / (first_non_neg.beat - last_neg.beat);
                    (
                        last_neg.bpm + frac * (first_non_neg.bpm - last_neg.bpm),
                        true,
                    )
                } else {
                    (last_neg.bpm, false)
                }
            } else {
                (last_neg.bpm, false)
            }
        } else {
            // Ableton sentinel (e.g. Time="-63072000") holds constant BPM up to first beat >= 0.0.
            (last_neg.bpm, false)
        }
    } else {
        (tempo_map.initial_bpm, false)
    };

    let tail = &points[first_non_neg_idx..];
    if tail.is_empty() {
        return Ok(target_beat * 60.0 / effective_initial_bpm);
    }

    if target_beat <= tail[0].beat {
        if crosses_zero_ramp && tail[0].beat > 0.0 {
            let end_bpm = effective_initial_bpm
                + (target_beat / tail[0].beat) * (tail[0].bpm - effective_initial_bpm);
            return Ok(integrate_linear_ramp_trapezoidal(
                0.0,
                target_beat,
                effective_initial_bpm,
                end_bpm,
            ));
        }
        return Ok(target_beat * 60.0 / effective_initial_bpm);
    }

    let mut cursor_bpm = if tail[0].beat > 0.0 {
        if crosses_zero_ramp {
            elapsed_sec += integrate_linear_ramp_trapezoidal(
                0.0,
                tail[0].beat,
                effective_initial_bpm,
                tail[0].bpm,
            );
        } else {
            elapsed_sec += tail[0].beat * 60.0 / effective_initial_bpm;
        }
        cursor_beat = tail[0].beat;
        tail[0].bpm
    } else {
        tail[0].bpm
    };

    for seg in tail.windows(2) {
        let p0 = &seg[0];
        let p1 = &seg[1];

        if p1.beat <= cursor_beat {
            // Zero-length instantaneous tempo jump at the same beat.
            cursor_bpm = p1.bpm;
            continue;
        }

        let seg_start = p0.beat.max(cursor_beat);
        let start_bpm = if seg_start > p0.beat {
            let frac = (seg_start - p0.beat) / (p1.beat - p0.beat);
            p0.bpm + frac * (p1.bpm - p0.bpm)
        } else {
            p0.bpm
        };

        if target_beat <= p1.beat {
            let frac = (target_beat - p0.beat) / (p1.beat - p0.beat);
            let end_bpm = p0.bpm + frac * (p1.bpm - p0.bpm);
            elapsed_sec +=
                integrate_linear_ramp_trapezoidal(seg_start, target_beat, start_bpm, end_bpm);
            return Ok(elapsed_sec);
        }

        elapsed_sec += integrate_linear_ramp_trapezoidal(seg_start, p1.beat, start_bpm, p1.bpm);
        cursor_beat = p1.beat;
        cursor_bpm = p1.bpm;
    }

    if target_beat > cursor_beat {
        elapsed_sec += (target_beat - cursor_beat) * 60.0 / cursor_bpm;
    }
    Ok(elapsed_sec)
}

/// Converts timeline `target_sec >= 0.0` back into Ableton Live beats under [`TempoAutomationMap`].
pub fn seconds_to_beats(
    tempo_map: &TempoAutomationMap,
    target_sec: f64,
) -> Result<f64, DspExtractorError> {
    tempo_map.validate()?;
    if !target_sec.is_finite() || target_sec < 0.0 {
        return Err(DspExtractorError::InvalidTempoMap(format!(
            "target seconds must be finite and non-negative, got {target_sec}"
        )));
    }
    if target_sec == 0.0 {
        return Ok(0.0);
    }
    if tempo_map.points.is_empty() {
        return Ok(target_sec * tempo_map.initial_bpm / 60.0);
    }

    let max_bpm = tempo_map
        .points
        .iter()
        .fold(tempo_map.initial_bpm, |acc, pt| acc.max(pt.bpm));
    let mut lo = 0.0_f64;
    let mut hi = (target_sec * max_bpm / 60.0).max(1.0);
    for _ in 0..32 {
        if beats_to_seconds(tempo_map, hi)? >= target_sec {
            break;
        }
        lo = hi;
        hi *= 2.0;
    }
    for _ in 0..44 {
        let mid = f64::midpoint(lo, hi);
        if beats_to_seconds(tempo_map, mid)? < target_sec {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Ok(f64::midpoint(lo, hi))
}

/// Evaluates an ordered list of Ableton Live audio warp markers at `beat_time` via piecewise linear
/// interpolation (extrapolating linearly from the nearest segment outside the marker bounds).
#[must_use]
pub fn warp_beat_to_seconds(markers: &[WarpMarkerPoint], beat_time: f64, fallback_bpm: f64) -> f64 {
    if markers.is_empty() {
        let safe_bpm = if fallback_bpm > 0.0 && fallback_bpm.is_finite() {
            fallback_bpm
        } else {
            120.0
        };
        return beat_time * 60.0 / safe_bpm;
    }
    if markers.len() == 1 {
        let m = &markers[0];
        let safe_bpm = if fallback_bpm > 0.0 && fallback_bpm.is_finite() {
            fallback_bpm
        } else {
            120.0
        };
        return m.sec_time + (beat_time - m.beat_time) * 60.0 / safe_bpm;
    }

    if beat_time <= markers[0].beat_time {
        return interpolate_pair(&markers[0], &markers[1], beat_time, fallback_bpm);
    }
    for pair in markers.windows(2) {
        if beat_time <= pair[1].beat_time {
            return interpolate_pair(&pair[0], &pair[1], beat_time, fallback_bpm);
        }
    }
    let len = markers.len();
    interpolate_pair(
        &markers[len - 2],
        &markers[len - 1],
        beat_time,
        fallback_bpm,
    )
}

fn interpolate_pair(
    a: &WarpMarkerPoint,
    b: &WarpMarkerPoint,
    beat_time: f64,
    fallback_bpm: f64,
) -> f64 {
    let d_beat = b.beat_time - a.beat_time;
    if d_beat.abs() <= 1e-12 {
        let safe_bpm = if fallback_bpm > 0.0 && fallback_bpm.is_finite() {
            fallback_bpm
        } else {
            120.0
        };
        return a.sec_time + (beat_time - a.beat_time) * 60.0 / safe_bpm;
    }
    let ratio = (beat_time - a.beat_time) / d_beat;
    a.sec_time + ratio * (b.sec_time - a.sec_time)
}

fn integrate_linear_ramp_trapezoidal(b0: f64, b1: f64, bpm0: f64, bpm1: f64) -> f64 {
    let span = b1 - b0;
    if span <= 0.0 {
        return 0.0;
    }
    if (bpm1 - bpm0).abs() <= 1e-12 {
        return span * 60.0 / bpm0;
    }

    // Adaptive composite trapezoidal quadrature: dense enough for machine-precision (< 1e-10 s) on ramps.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let steps = ((span * 128.0).ceil() as usize).clamp(64, 16_384);
    #[allow(clippy::cast_precision_loss)]
    let steps_f = steps as f64;
    let h = span / steps_f;

    let mut sum = f64::midpoint(60.0 / bpm0, 60.0 / bpm1);
    for i in 1..steps {
        #[allow(clippy::cast_precision_loss)]
        let u = (i as f64) / steps_f;
        let bpm = bpm0 + u * (bpm1 - bpm0);
        sum += 60.0 / bpm;
    }
    sum * h
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensic_types::TempoPoint;

    #[test]
    fn ableton_negative_sentinel_tempo_point_does_not_inflate_duration() {
        let map = TempoAutomationMap {
            initial_bpm: 120.0,
            points: vec![
                TempoPoint {
                    beat: -63_072_000.0,
                    bpm: 78.5,
                },
                TempoPoint {
                    beat: 320.0,
                    bpm: 78.5,
                },
            ],
        };
        let sec = beats_to_seconds(&map, 320.0).expect("beats_to_seconds");
        let expected = 320.0 * 60.0 / 78.5;
        assert!(
            (sec - expected).abs() < 1e-6,
            "expected ~{expected:.6} s, got {sec}"
        );
    }
}
