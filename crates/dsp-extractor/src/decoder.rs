use std::io::Cursor;

use blake3::Hasher;
use forensic_types::{Blake3Hex, DOMAIN_SEP_PCM_CANONICAL_V1, PcmFormatSummary};
use symphonia::core::audio::sample::Sample;
use symphonia::core::codecs::audio::AudioDecoderOptions;
use symphonia::core::errors::Error as SymphoniaError;
use symphonia::core::formats::probe::Hint;
use symphonia::core::formats::{FormatOptions, TrackType};
use symphonia::core::io::{MediaSourceStream, MediaSourceStreamOptions};
use symphonia::core::meta::MetadataOptions;

use crate::error::DspExtractorError;

/// Defensive maximum audio container size (512 MiB) to prevent memory exhaustion.
pub const MAX_AUDIO_CONTAINER_BYTES: usize = 512 * 1024 * 1024;

/// Container format hint for pure-Rust audio decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioContainerHint {
    /// Detect format from leading magic bytes (`RIFF`/`RF64`, `fLaC`, `FORM`) or probe automatically.
    Auto,
    /// RIFF/RF64 WAVE container (`.wav`).
    Wav,
    /// Native Free Lossless Audio Codec container (`.flac`).
    Flac,
    /// Audio Interchange File Format container (`.aiff` / `.aif`).
    Aiff,
}

impl AudioContainerHint {
    #[must_use]
    pub(crate) fn infer_extension(self, bytes: &[u8]) -> Option<&'static str> {
        match self {
            Self::Wav => Some("wav"),
            Self::Flac => Some("flac"),
            Self::Aiff => Some("aiff"),
            Self::Auto => {
                if bytes.starts_with(b"RIFF") || bytes.starts_with(b"RF64") {
                    Some("wav")
                } else if bytes.starts_with(b"fLaC") {
                    Some("flac")
                } else if bytes.starts_with(b"FORM") {
                    Some("aiff")
                } else {
                    None
                }
            }
        }
    }
}

/// Decoded canonical `PCM` payload paired with its metadata-invariant `BLAKE3` digest.
#[derive(Debug, Clone)]
pub struct DecodedPcm {
    /// Verified stream format summary.
    pub format: PcmFormatSummary,
    /// `BLAKE3` digest computed exclusively over canonical decoded `PCM` samples (`f64` LE).
    pub pcm_audio_blake3: Blake3Hex,
    /// Normalized `f64` interleaved samples in `[-1.0, 1.0]` (or headroom range for float `PCM`).
    pub interleaved_f64: Vec<f64>,
}

impl DecodedPcm {
    /// Downmixes interleaved channels to a mono `Vec<f64>` by arithmetic channel averaging.
    #[must_use]
    pub fn mono_samples(&self) -> Vec<f64> {
        let ch = usize::from(self.format.channels);
        if ch <= 1 {
            return self.interleaved_f64.clone();
        }
        let inv = 1.0 / f64::from(self.format.channels);
        self.interleaved_f64
            .chunks_exact(ch)
            .map(|frame| frame.iter().copied().sum::<f64>() * inv)
            .collect()
    }

    /// Extracts `(left, right)` channel vectors (duplicating mono to both channels when `channels == 1`).
    #[must_use]
    pub fn stereo_channels(&self) -> (Vec<f64>, Vec<f64>) {
        let ch = usize::from(self.format.channels);
        if ch <= 1 {
            let mono = self.interleaved_f64.clone();
            return (mono.clone(), mono);
        }
        let frame_count = self.interleaved_f64.len() / ch;
        let mut left = Vec::with_capacity(frame_count);
        let mut right = Vec::with_capacity(frame_count);
        for frame in self.interleaved_f64.chunks_exact(ch) {
            left.push(frame[0]);
            right.push(frame[1]);
        }
        (left, right)
    }
}

/// Decodes a `WAV`, `FLAC`, or `AIFF` byte stream into canonical `f64` `PCM` and its `pcm_audio_blake3`.
pub fn decode_audio_bytes(
    bytes: &[u8],
    hint: AudioContainerHint,
) -> Result<DecodedPcm, DspExtractorError> {
    decode_with_policy(bytes, hint, true)
}

/// Streams a `WAV`, `FLAC`, or `AIFF` byte stream to compute `pcm_audio_blake3` and [`PcmFormatSummary`]
/// without retaining the full decoded waveform in memory.
pub fn compute_pcm_audio_blake3_only(
    bytes: &[u8],
    hint: AudioContainerHint,
) -> Result<(PcmFormatSummary, Blake3Hex), DspExtractorError> {
    let decoded = decode_with_policy(bytes, hint, false)?;
    Ok((decoded.format, decoded.pcm_audio_blake3))
}

fn decode_with_policy(
    bytes: &[u8],
    container_hint: AudioContainerHint,
    retain_samples: bool,
) -> Result<DecodedPcm, DspExtractorError> {
    if bytes.is_empty() {
        return Err(DspExtractorError::EmptyAudio);
    }
    if bytes.len() > MAX_AUDIO_CONTAINER_BYTES {
        return Err(DspExtractorError::ContainerTooLarge {
            size_bytes: bytes.len(),
            max_bytes: MAX_AUDIO_CONTAINER_BYTES,
        });
    }

    let mut hint = Hint::new();
    if let Some(ext) = container_hint.infer_extension(bytes) {
        hint.with_extension(ext);
    }

    let mss = MediaSourceStream::new(
        Box::new(Cursor::new(bytes.to_vec())),
        MediaSourceStreamOptions::default(),
    );
    let mut format = symphonia::default::get_probe()
        .probe(
            &hint,
            mss,
            FormatOptions::default(),
            MetadataOptions::default(),
        )
        .map_err(|err| DspExtractorError::UnsupportedOrMalformedContainer(err.to_string()))?;

    let track = format
        .default_track(TrackType::Audio)
        .ok_or_else(|| {
            DspExtractorError::UnsupportedOrMalformedContainer(
                "no default audio track found".to_owned(),
            )
        })?
        .clone();

    let audio_params = track
        .codec_params
        .as_ref()
        .and_then(|params| params.audio())
        .ok_or_else(|| {
            DspExtractorError::UnsupportedOrMalformedContainer(
                "audio track lacks audio codec parameters".to_owned(),
            )
        })?;

    let decoder = symphonia::default::get_codecs()
        .make_audio_decoder(audio_params, &AudioDecoderOptions::default())
        .map_err(|err| DspExtractorError::UnsupportedOrMalformedContainer(err.to_string()))?;

    let expected_rate = audio_params.sample_rate.ok_or_else(|| {
        DspExtractorError::UnsupportedOrMalformedContainer(
            "missing sample rate metadata".to_owned(),
        )
    })?;
    let expected_channels_usize = audio_params
        .channels
        .as_ref()
        .map(symphonia::core::audio::Channels::count)
        .ok_or_else(|| {
            DspExtractorError::UnsupportedOrMalformedContainer(
                "missing channel layout metadata".to_owned(),
            )
        })?;
    let expected_channels = u16::try_from(expected_channels_usize).map_err(|_| {
        DspExtractorError::InvalidAudioSpec {
            sample_rate_hz: expected_rate,
            channels: u16::MAX,
        }
    })?;
    if expected_rate == 0 || expected_channels == 0 {
        return Err(DspExtractorError::InvalidAudioSpec {
            sample_rate_hz: expected_rate,
            channels: expected_channels,
        });
    }

    decode_track_packets(
        format.as_mut(),
        decoder,
        track.id,
        expected_rate,
        expected_channels,
        retain_samples,
    )
}

fn decode_track_packets(
    format: &mut dyn symphonia::core::formats::FormatReader,
    mut decoder: Box<dyn symphonia::core::codecs::audio::AudioDecoder>,
    track_id: u32,
    expected_rate: u32,
    expected_channels: u16,
    retain_samples: bool,
) -> Result<DecodedPcm, DspExtractorError> {
    let mut hasher = Hasher::new();
    hasher.update(DOMAIN_SEP_PCM_CANONICAL_V1);
    hasher.update(&expected_rate.to_le_bytes());
    hasher.update(&expected_channels.to_le_bytes());

    let mut interleaved_f64 = Vec::new();
    let mut scratch: Vec<f64> = Vec::new();
    let mut total_frames: u64 = 0;

    loop {
        let packet_opt = format
            .next_packet()
            .map_err(|err| DspExtractorError::UnsupportedOrMalformedContainer(err.to_string()))?;
        let Some(packet) = packet_opt else {
            break;
        };
        if packet.track_id != track_id {
            continue;
        }
        match decoder.decode(&packet) {
            Ok(audio_buf) => {
                let spec = audio_buf.spec();
                let packet_rate = spec.rate();
                let packet_ch = u16::try_from(spec.channels().count()).unwrap_or(0);
                if packet_rate != expected_rate || packet_ch != expected_channels {
                    return Err(DspExtractorError::InvalidAudioSpec {
                        sample_rate_hz: packet_rate,
                        channels: packet_ch,
                    });
                }

                let sample_count = audio_buf.samples_interleaved();
                if sample_count == 0 {
                    continue;
                }
                scratch.resize(sample_count, f64::MID);
                audio_buf.copy_to_slice_interleaved(&mut scratch);

                let frame_count = sample_count / usize::from(expected_channels);
                total_frames = total_frames.saturating_add(u64::try_from(frame_count).unwrap_or(0));

                for sample in &mut scratch {
                    if !sample.is_finite() {
                        return Err(DspExtractorError::NonFiniteSample);
                    }
                    if *sample == 0.0 {
                        *sample = 0.0;
                    }
                    hasher.update(&sample.to_le_bytes());
                }

                if retain_samples {
                    interleaved_f64.extend_from_slice(&scratch);
                }
            }
            Err(SymphoniaError::DecodeError(msg)) => {
                return Err(DspExtractorError::UnsupportedOrMalformedContainer(format!(
                    "corrupted audio packet: {msg}"
                )));
            }
            Err(err) => {
                return Err(DspExtractorError::UnsupportedOrMalformedContainer(
                    err.to_string(),
                ));
            }
        }
    }

    if total_frames == 0 {
        return Err(DspExtractorError::EmptyAudio);
    }

    #[allow(clippy::cast_precision_loss)]
    let duration_seconds = (total_frames as f64) / f64::from(expected_rate);
    let summary = PcmFormatSummary {
        sample_rate_hz: expected_rate,
        channels: expected_channels,
        total_frames,
        duration_seconds,
    };
    summary.validate()?;

    Ok(DecodedPcm {
        format: summary,
        pcm_audio_blake3: Blake3Hex::from_bytes(*hasher.finalize().as_bytes()),
        interleaved_f64,
    })
}
