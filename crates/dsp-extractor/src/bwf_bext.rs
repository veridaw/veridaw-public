use forensic_types::BwfBextSummary;
use time::{Date, Month, PrimitiveDateTime, Time};

use crate::error::DspExtractorError;

const MIN_BEXT_V0_BYTES: usize = 348;
const MIN_BEXT_V1_BYTES: usize = 412;

/// Parses a RIFF/RF64 WAVE byte stream and extracts EBU Tech 3285 `bext` metadata when present.
///
/// Returns `Ok(None)` for non-WAVE inputs or WAVE containers without a `bext` chunk.
pub fn parse_bwf_bext(bytes: &[u8]) -> Result<Option<BwfBextSummary>, DspExtractorError> {
    if bytes.len() < 12 {
        return Ok(None);
    }
    let is_riff = &bytes[0..4] == b"RIFF" || &bytes[0..4] == b"RF64";
    if !is_riff || &bytes[8..12] != b"WAVE" {
        return Ok(None);
    }

    let mut cursor: usize = 12;
    while cursor.saturating_add(8) <= bytes.len() {
        let chunk_id = &bytes[cursor..cursor + 4];
        let chunk_size_u32 = u32::from_le_bytes([
            bytes[cursor + 4],
            bytes[cursor + 5],
            bytes[cursor + 6],
            bytes[cursor + 7],
        ]);
        let payload_start = cursor + 8;

        // Ignore RF64 placeholder 0xFFFF_FFFF on giant data chunks once past headers.
        let Some(chunk_len) = usize::try_from(chunk_size_u32).ok() else {
            break;
        };
        let Some(payload_end) = payload_start.checked_add(chunk_len) else {
            break;
        };
        if payload_end > bytes.len() {
            if chunk_id == b"bext" {
                return Err(DspExtractorError::BwfBextMalformed(
                    "bext chunk length exceeds container bounds".to_owned(),
                ));
            }
            break;
        }

        if chunk_id == b"bext" {
            let summary = decode_bext_payload(&bytes[payload_start..payload_end])?;
            return Ok(Some(summary));
        }

        let padded_len = chunk_len.saturating_add(chunk_len & 1);
        let Some(next_cursor) = payload_start.checked_add(padded_len) else {
            break;
        };
        cursor = next_cursor;
    }

    Ok(None)
}

fn decode_bext_payload(payload: &[u8]) -> Result<BwfBextSummary, DspExtractorError> {
    if payload.len() < MIN_BEXT_V0_BYTES {
        return Err(DspExtractorError::BwfBextMalformed(format!(
            "bext payload too short ({} bytes, minimum {MIN_BEXT_V0_BYTES})",
            payload.len()
        )));
    }

    let date_raw = trim_ascii_field(&payload[320..330]);
    let time_raw = trim_ascii_field(&payload[330..338]);

    let time_ref_low = u32::from_le_bytes([payload[338], payload[339], payload[340], payload[341]]);
    let time_ref_high =
        u32::from_le_bytes([payload[342], payload[343], payload[344], payload[345]]);
    let time_reference_samples = (u64::from(time_ref_high) << 32) | u64::from(time_ref_low);
    let version = u16::from_le_bytes([payload[346], payload[347]]);

    let has_non_empty_umid = if version >= 1 && payload.len() >= MIN_BEXT_V1_BYTES {
        payload[348..MIN_BEXT_V1_BYTES].iter().any(|&b| b != 0)
    } else {
        false
    };

    let (origination_timestamp_utc, has_valid_temporal_coherence) =
        parse_origination_utc(date_raw, time_raw);

    Ok(BwfBextSummary {
        version,
        origination_timestamp_utc,
        time_reference_samples,
        has_valid_temporal_coherence,
        has_non_empty_umid,
    })
}

fn trim_ascii_field(slice: &[u8]) -> &str {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let valid = &slice[..end];
    std::str::from_utf8(valid).map_or("", str::trim)
}

fn parse_origination_utc(date_str: &str, time_str: &str) -> (Option<i64>, bool) {
    if date_str.len() != 10 || time_str.len() != 8 {
        return (None, false);
    }

    let db = date_str.as_bytes();
    let tb = time_str.as_bytes();
    let valid_seps = matches!(db[4], b'-' | b':' | b'/')
        && matches!(db[7], b'-' | b':' | b'/')
        && matches!(tb[2], b':' | b'-')
        && matches!(tb[5], b':' | b'-');
    if !valid_seps {
        return (None, false);
    }

    let Ok(year) = date_str[0..4].parse::<i32>() else {
        return (None, false);
    };
    let Ok(month_u8) = date_str[5..7].parse::<u8>() else {
        return (None, false);
    };
    let Ok(day) = date_str[8..10].parse::<u8>() else {
        return (None, false);
    };
    let Ok(hour) = time_str[0..2].parse::<u8>() else {
        return (None, false);
    };
    let Ok(minute) = time_str[3..5].parse::<u8>() else {
        return (None, false);
    };
    let Ok(second) = time_str[6..8].parse::<u8>() else {
        return (None, false);
    };

    let Ok(month) = Month::try_from(month_u8) else {
        return (None, false);
    };
    let Ok(date) = Date::from_calendar_date(year, month, day) else {
        return (None, false);
    };
    let Ok(time_of_day) = Time::from_hms(hour, minute, second) else {
        return (None, false);
    };

    let unix_ts = PrimitiveDateTime::new(date, time_of_day)
        .assume_utc()
        .unix_timestamp();

    // Reject common dummy/epoch placeholders (1970-01-01, 1980-01-01, 0000-xx-xx) for coherence.
    let plausible_daw_era = (1995..=2100).contains(&year);
    (Some(unix_ts), plausible_daw_era)
}
