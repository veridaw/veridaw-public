use std::f64::consts::PI;
use std::io::Cursor;

use c2pa::assertions::DigitalSourceType;
use c2pa::{Builder, BuilderIntent, SigningAlg, create_signer};
use forensic_types::{
    Blake3Hex, LocalMidiActivityEvent, MAX_LATENT_SPECTRAL_JSON_BYTES, SampleCategory,
    TempoAutomationMap, TempoPoint, WarpMarkerPoint,
};
use hound::{SampleFormat, WavSpec, WavWriter};
use realfft::RealFftPlanner;

use crate::butterworth::zero_phase_butterworth_bandpass;
use crate::bwf_bext::parse_bwf_bext;
use crate::correlation::{
    ArrangementAudioClip, compute_master_arrangement_correlation,
    compute_master_arrangement_correlation_with_master_automation,
};
use crate::decoder::{AudioContainerHint, compute_pcm_audio_blake3_only, decode_audio_bytes};
use crate::error::DspExtractorError;
use crate::perceptual_fp::{compare_perceptual_fingerprints, compute_perceptual_fingerprint};
use crate::stem_split::analyze_stem_split_forensics;
use crate::tempo_map::beats_to_seconds;
use crate::welch_telemetry::{compute_latent_spectral_telemetry, inspect_long_sample};

// TEST-ONLY UNTRUSTED SYNTHETIC FIXTURE (`O=VeriDAW Synthetic Test`, Ed25519).
// Used solely in unit tests to construct offline C2PA JUMBF manifests in memory.
const SYNTHETIC_TEST_CERT_CHAIN_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBsjCCAWSgAwIBAgIBAjAFBgMrZXAwRzEfMB0GA1UECgwWVmVyaURBVyBTeW50\n\
aGV0aWMgVGVzdDEkMCIGA1UEAwwbVmVyaURBVyBVbnRydXN0ZWQgVGVzdCBSb290\n\
MB4XDTI2MDEwMTAwMDAwMFoXDTM1MTIzMDAwMDAwMFowRzEfMB0GA1UECgwWVmVy\n\
aURBVyBTeW50aGV0aWMgVGVzdDEkMCIGA1UEAwwbVmVyaURBVyBVbnRydXN0ZWQg\n\
VGVzdCBMZWFmMCowBQYDK2VwAyEAWHqfndveaiMp4PWTwiOd8hMI1ELvZ8c4bDtf\n\
Sjk7PzmjdTBzMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQM\n\
MAoGCCsGAQUFBwMEMB0GA1UdDgQWBBQgwXbQZ843fPxZ120+mgSc+WpInjAfBgNV\n\
HSMEGDAWgBSlpcdlstdyQO3zmzZS2m+axUmUUzAFBgMrZXADQQAw5e0pl0CqSjfr\n\
DXhbp9DDhYWspqxCa522aSq0CXAUL6aLz2Z3iVaBsrey058VKCMFovaKo2mgsE41\n\
rmxAZNwF\n\
-----END CERTIFICATE-----\n\
-----BEGIN CERTIFICATE-----\n\
MIIBgjCCATSgAwIBAgIBATAFBgMrZXAwRzEfMB0GA1UECgwWVmVyaURBVyBTeW50\n\
aGV0aWMgVGVzdDEkMCIGA1UEAwwbVmVyaURBVyBVbnRydXN0ZWQgVGVzdCBSb290\n\
MB4XDTI2MDEwMTAwMDAwMFoXDTM1MTIzMDAwMDAwMFowRzEfMB0GA1UECgwWVmVy\n\
aURBVyBTeW50aGV0aWMgVGVzdDEkMCIGA1UEAwwbVmVyaURBVyBVbnRydXN0ZWQg\n\
VGVzdCBSb290MCowBQYDK2VwAyEAMHsVEEc8adAB5OgZgKdK8gRPM5bqfQeXDXeL\n\
1BcT+z+jRTBDMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEGMB0G\n\
A1UdDgQWBBSlpcdlstdyQO3zmzZS2m+axUmUUzAFBgMrZXADQQDgcXWfY5pJ0sBb\n\
gkXkGgJXEq+Clr4NwFUTxR1F1AO4ajeff5Ancp/KUstuG01Moyf0COIGc3yq12Mg\n\
uFO6SScL\n\
-----END CERTIFICATE-----\n";

const SYNTHETIC_TEST_PRIVATE_KEY_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----\n\
MC4CAQAwBQYDK2VwBCIEIKQA/75esBAwd3IP676M3PKTWhkHzOA7+exQNtjgBVxY\n\
-----END PRIVATE KEY-----\n";

fn encode_wav_i16(samples: &[i16], channels: u16, sample_rate_hz: u32) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    let spec = WavSpec {
        channels,
        sample_rate: sample_rate_hz,
        bits_per_sample: 16,
        sample_format: SampleFormat::Int,
    };
    {
        let mut writer = WavWriter::new(&mut cursor, spec).expect("wav writer");
        for &s in samples {
            writer.write_sample(s).expect("write i16 sample");
        }
        writer.finalize().expect("finalize wav");
    }
    cursor.into_inner()
}

fn encode_wav_i24(samples: &[i32], channels: u16, sample_rate_hz: u32) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    let spec = WavSpec {
        channels,
        sample_rate: sample_rate_hz,
        bits_per_sample: 24,
        sample_format: SampleFormat::Int,
    };
    {
        let mut writer = WavWriter::new(&mut cursor, spec).expect("wav writer");
        for &s in samples {
            writer.write_sample(s).expect("write i24 sample");
        }
        writer.finalize().expect("finalize wav");
    }
    cursor.into_inner()
}

fn append_riff_chunk(wav: &[u8], chunk_id: [u8; 4], payload: &[u8]) -> Vec<u8> {
    assert!(wav.starts_with(b"RIFF") && wav.len() >= 12);
    let mut out = wav.to_vec();
    out.extend_from_slice(&chunk_id);
    let payload_len = u32::try_from(payload.len()).expect("chunk len fits u32");
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(payload);
    if payload.len() % 2 != 0 {
        out.push(0);
    }
    let riff_size = u32::try_from(out.len() - 8).expect("riff len fits u32");
    out[4..8].copy_from_slice(&riff_size.to_le_bytes());
    out
}

fn build_synthetic_aiff_16bit(mono_samples: &[i16], sample_rate_hz: u32) -> Vec<u8> {
    // Only exact standard 44100 or 48000 80-bit IEEE extended rates needed for test container.
    let rate_ext: [u8; 10] = match sample_rate_hz {
        44_100 => [0x40, 0x0E, 0xAC, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        48_000 => [0x40, 0x0E, 0xBB, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => panic!("unsupported test AIFF rate"),
    };
    let num_frames = u32::try_from(mono_samples.len()).expect("frames fit u32");
    let ssnd_payload_len = 8 + mono_samples.len() * 2;
    let total_form_payload = 4 + (8 + 18) + (8 + ssnd_payload_len);

    let mut out = Vec::with_capacity(8 + total_form_payload);
    out.extend_from_slice(b"FORM");
    out.extend_from_slice(
        &u32::try_from(total_form_payload)
            .expect("form len fits u32")
            .to_be_bytes(),
    );
    out.extend_from_slice(b"AIFF");

    // COMM chunk (18 bytes)
    out.extend_from_slice(b"COMM");
    out.extend_from_slice(&18_u32.to_be_bytes());
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&num_frames.to_be_bytes());
    out.extend_from_slice(&16_u16.to_be_bytes());
    out.extend_from_slice(&rate_ext);

    // SSND chunk (8 bytes offset/blockSize + big-endian samples)
    out.extend_from_slice(b"SSND");
    out.extend_from_slice(
        &u32::try_from(ssnd_payload_len)
            .expect("ssnd len fits u32")
            .to_be_bytes(),
    );
    out.extend_from_slice(&0_u32.to_be_bytes());
    out.extend_from_slice(&0_u32.to_be_bytes());
    for &s in mono_samples {
        out.extend_from_slice(&s.to_be_bytes());
    }
    out
}

fn build_bext_payload(
    date: &[u8; 10],
    time: [u8; 8],
    time_ref: u64,
    version: u16,
    umid: Option<[u8; 64]>,
) -> Vec<u8> {
    let mut payload = vec![0_u8; 602];
    payload[0..14].copy_from_slice(b"VeriDAW Export");
    payload[320..330].copy_from_slice(date);
    payload[330..338].copy_from_slice(&time);
    #[allow(clippy::cast_possible_truncation)]
    let low = (time_ref & 0xFFFF_FFFF) as u32;
    let high = ((time_ref >> 32) & 0xFFFF_FFFF) as u32;
    payload[338..342].copy_from_slice(&low.to_le_bytes());
    payload[342..346].copy_from_slice(&high.to_le_bytes());
    payload[346..348].copy_from_slice(&version.to_le_bytes());
    if let Some(u) = umid {
        payload[348..412].copy_from_slice(&u);
    }
    payload
}

#[test]
fn pcm_blake3_is_metadata_invariant_and_bit_flip_sensitive() {
    let sample_rate = 44_100_u32;
    let mut stereo_samples = Vec::with_capacity(44_100 * 2);
    for i in 0..44_100 {
        let t = f64::from(i) / f64::from(sample_rate);
        #[allow(clippy::cast_possible_truncation)]
        let left = ((2.0 * PI * 440.0 * t).sin() * 14_000.0).round() as i16;
        #[allow(clippy::cast_possible_truncation)]
        let right = ((2.0 * PI * 554.37 * t).sin() * 14_000.0).round() as i16;
        stereo_samples.push(left);
        stereo_samples.push(right);
    }

    let base_wav = encode_wav_i16(&stereo_samples, 2, sample_rate);
    let bext_payload = build_bext_payload(b"2026-03-14", *b"09:15:00", 88_200, 1, None);
    let wav_with_metadata = append_riff_chunk(
        &append_riff_chunk(&base_wav, *b"bext", &bext_payload),
        *b"JUNK",
        b"SYNTHETIC_METADATA_ONLY",
    );

    let (fmt_a, hash_a) =
        compute_pcm_audio_blake3_only(&base_wav, AudioContainerHint::Wav).expect("base wav");
    let decoded_b =
        decode_audio_bytes(&wav_with_metadata, AudioContainerHint::Auto).expect("meta wav");

    assert_eq!(fmt_a.sample_rate_hz, 44_100);
    assert_eq!(fmt_a.channels, 2);
    assert_eq!(fmt_a.total_frames, 44_100);
    assert_eq!(hash_a, decoded_b.pcm_audio_blake3);

    // Flip 1 single bit in 1 PCM sample: digest MUST strictly change.
    let mut flipped = stereo_samples;
    flipped[1024] ^= 1;
    let flipped_wav = encode_wav_i16(&flipped, 2, sample_rate);
    let (_, hash_flipped) =
        compute_pcm_audio_blake3_only(&flipped_wav, AudioContainerHint::Wav).expect("flipped wav");
    assert_ne!(hash_a, hash_flipped);
}

#[test]
fn decoder_supports_wav_24bit_and_aiff_and_rejects_empty() {
    assert!(matches!(
        decode_audio_bytes(&[], AudioContainerHint::Auto),
        Err(DspExtractorError::EmptyAudio)
    ));

    let samples_24: Vec<i32> = (0..4096)
        .map(|i| {
            let t = f64::from(i) / 48_000.0;
            #[allow(clippy::cast_possible_truncation)]
            let v = ((2.0 * PI * 330.0 * t).sin() * 4_000_000.0).round() as i32;
            v
        })
        .collect();
    let wav24 = encode_wav_i24(&samples_24, 1, 48_000);
    let decoded24 = decode_audio_bytes(&wav24, AudioContainerHint::Wav).expect("24-bit wav");
    assert_eq!(decoded24.format.sample_rate_hz, 48_000);
    assert_eq!(decoded24.format.total_frames, 4096);

    let samples_16: Vec<i16> = (0..4096)
        .map(|i| {
            let t = f64::from(i) / 44_100.0;
            #[allow(clippy::cast_possible_truncation)]
            let v = ((2.0 * PI * 220.0 * t).sin() * 12_000.0).round() as i16;
            v
        })
        .collect();
    let aiff = build_synthetic_aiff_16bit(&samples_16, 44_100);
    let decoded_aiff = decode_audio_bytes(&aiff, AudioContainerHint::Auto).expect("aiff decode");
    assert_eq!(decoded_aiff.format.sample_rate_hz, 44_100);
    assert_eq!(decoded_aiff.format.channels, 1);
    assert_eq!(decoded_aiff.format.total_frames, 4096);
}

#[test]
fn bwf_bext_parser_validates_coherence_umid_and_corruption() {
    let base_wav = encode_wav_i16(&vec![0_i16; 1024], 1, 44_100);
    assert_eq!(parse_bwf_bext(&base_wav).expect("no bext"), None);

    let mut umid = [0_u8; 64];
    umid[0] = 0xAB;
    umid[63] = 0xCD;
    let bext_valid = build_bext_payload(
        b"2025-11-18",
        *b"14:32:10",
        0x0000_0002_0000_1000,
        1,
        Some(umid),
    );
    let wav_valid = append_riff_chunk(&base_wav, *b"bext", &bext_valid);
    let parsed = parse_bwf_bext(&wav_valid)
        .expect("parse valid bext")
        .expect("some bext");
    assert_eq!(parsed.version, 1);
    assert_eq!(parsed.time_reference_samples, 0x0000_0002_0000_1000);
    assert!(parsed.has_valid_temporal_coherence);
    assert!(parsed.has_non_empty_umid);
    assert_eq!(parsed.origination_timestamp_utc, Some(1_763_476_330));

    let bext_epoch = build_bext_payload(b"1970-01-01", *b"00:00:00", 0, 1, None);
    let wav_epoch = append_riff_chunk(&base_wav, *b"bext", &bext_epoch);
    let epoch_summary = parse_bwf_bext(&wav_epoch)
        .expect("parse epoch bext")
        .expect("some epoch");
    assert!(!epoch_summary.has_valid_temporal_coherence);
    assert!(!epoch_summary.has_non_empty_umid);

    let wav_corrupt = append_riff_chunk(&base_wav, *b"bext", &[1_u8; 64]);
    assert!(matches!(
        parse_bwf_bext(&wav_corrupt),
        Err(DspExtractorError::BwfBextMalformed(_))
    ));
}

fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn next_unit_signed(state: &mut u64) -> f64 {
    let v = xorshift64(state) >> 11; // 53 random bits
    #[allow(clippy::cast_precision_loss)]
    let unit = (v as f64) / ((1_u64 << 53) as f64);
    unit * 2.0 - 1.0
}

fn generate_shaped_noise_channel(
    len: usize,
    sample_rate_hz: f64,
    seed: u64,
    rolloff_db_per_oct: f64,
    brickwall_hz: Option<f64>,
) -> Vec<f64> {
    let mut rng = seed.max(1);
    let mut time_in: Vec<f64> = (0..len).map(|_| next_unit_signed(&mut rng)).collect();

    let mut planner = RealFftPlanner::<f64>::new();
    let r2c = planner.plan_fft_forward(len);
    let c2r = planner.plan_fft_inverse(len);
    let mut spectrum = r2c.make_output_vec();
    r2c.process(&mut time_in, &mut spectrum)
        .expect("forward fft");

    let num_bins = spectrum.len();
    #[allow(clippy::cast_precision_loss)]
    let len_f = len as f64;
    for (k, bin) in spectrum.iter_mut().enumerate() {
        if k == 0 {
            bin.re = 0.0;
            bin.im = 0.0;
            continue;
        }
        #[allow(clippy::cast_precision_loss)]
        let freq = (k as f64) * sample_rate_hz / len_f;
        let slope_gain =
            10_f64.powf((-rolloff_db_per_oct * (freq.max(20.0) / 1000.0).log2()) / 20.0);
        let cliff_gain = match brickwall_hz {
            Some(cutoff) if freq > cutoff => 0.001, // -60 dB vocoder brickwall
            _ => 1.0,
        };
        *bin *= slope_gain * cliff_gain;
    }
    if len % 2 == 0 {
        spectrum[num_bins - 1].im = 0.0;
    }

    let mut time_out = c2r.make_output_vec();
    c2r.process(&mut spectrum, &mut time_out)
        .expect("inverse fft");
    for s in &mut time_out {
        *s /= len_f;
    }

    let rms = (time_out.iter().map(|s| s * s).sum::<f64>() / len_f)
        .sqrt()
        .max(1e-12);
    let gain = 0.15 / rms;
    for s in &mut time_out {
        *s = *s * gain + 0.0005 * next_unit_signed(&mut rng);
    }
    time_out
}

#[test]
fn welch_telemetry_stays_under_2kb_and_detects_vocoder_cliffs_and_phase_incoherence() {
    let rate = 48_000_u32;
    let frames = 131_072_usize; // ~2.73 s power of two at 48 kHz
    #[allow(clippy::cast_precision_loss)]
    let duration_sec = (frames as f64) / f64::from(rate);

    // 1) Coherent broadband full-spectrum stereo signal up to 24 kHz (no brickwall cliff).
    let nat_l = generate_shaped_noise_channel(frames, f64::from(rate), 0x1111_2222, 3.0, None);
    let nat_r: Vec<f64> = nat_l.iter().map(|&x| x * 0.85).collect();
    let mut nat_interleaved = Vec::with_capacity(frames * 2);
    for (&l, &r) in nat_l.iter().zip(nat_r.iter()) {
        nat_interleaved.push(l);
        nat_interleaved.push(r);
    }
    let nat_decoded = crate::decoder::DecodedPcm {
        format: forensic_types::PcmFormatSummary {
            sample_rate_hz: rate,
            channels: 2,
            total_frames: frames as u64,
            duration_seconds: duration_sec,
        },
        pcm_audio_blake3: Blake3Hex::from_bytes([1_u8; 32]),
        interleaved_f64: nat_interleaved,
    };
    let nat_tel = compute_latent_spectral_telemetry(&nat_decoded).expect("natural telemetry");
    let nat_json = serde_json::to_vec(&nat_tel).expect("serialize natural");
    assert!(
        nat_json.len() <= MAX_LATENT_SPECTRAL_JSON_BYTES,
        "serialized telemetry {} > 2048 B",
        nat_json.len()
    );
    assert_eq!(nat_tel.to_scalar_array().len(), 32);
    assert!(
        nat_tel.phase_coherence_q50 > 0.95,
        "expected coherent phase q50 > 0.95, got {}",
        nat_tel.phase_coherence_q50
    );
    assert!(
        nat_tel.max_drop_db_500hz_around_16k < 8.0,
        "expected smooth slope around 16k < 8 dB, got {}",
        nat_tel.max_drop_db_500hz_around_16k
    );

    // 2) 16 kHz vocoder brickwall + phase-incoherent pseudo-stereo.
    let voc16_l =
        generate_shaped_noise_channel(frames, f64::from(rate), 0x2222_AAAA, 3.0, Some(16_000.0));
    let voc16_r =
        generate_shaped_noise_channel(frames, f64::from(rate), 0x3333_BBBB, 3.0, Some(16_000.0));
    let mut voc16_interleaved = Vec::with_capacity(frames * 2);
    for (&l, &r) in voc16_l.iter().zip(voc16_r.iter()) {
        voc16_interleaved.push(l);
        voc16_interleaved.push(r);
    }
    let voc16_decoded = crate::decoder::DecodedPcm {
        format: forensic_types::PcmFormatSummary {
            sample_rate_hz: rate,
            channels: 2,
            total_frames: frames as u64,
            duration_seconds: duration_sec,
        },
        pcm_audio_blake3: Blake3Hex::from_bytes([2_u8; 32]),
        interleaved_f64: voc16_interleaved,
    };
    let voc16_tel = compute_latent_spectral_telemetry(&voc16_decoded).expect("vocoder 16k");
    assert!(
        voc16_tel.max_drop_db_500hz_around_16k > 35.0,
        "expected >35 dB drop around 16k, got {}",
        voc16_tel.max_drop_db_500hz_around_16k
    );
    assert!(
        voc16_tel.phase_coherence_q50 < 0.35,
        "expected incoherent phase q50 < 0.35, got {}",
        voc16_tel.phase_coherence_q50
    );

    // 3) 22.05 kHz vocoder brickwall at 48 kHz sample rate.
    let voc22_l =
        generate_shaped_noise_channel(frames, f64::from(rate), 0x4444_CCCC, 2.0, Some(22_050.0));
    let mut voc22_interleaved = Vec::with_capacity(frames * 2);
    for &l in &voc22_l {
        voc22_interleaved.push(l);
        voc22_interleaved.push(l);
    }
    let voc22_decoded = crate::decoder::DecodedPcm {
        format: forensic_types::PcmFormatSummary {
            sample_rate_hz: rate,
            channels: 2,
            total_frames: frames as u64,
            duration_seconds: duration_sec,
        },
        pcm_audio_blake3: Blake3Hex::from_bytes([3_u8; 32]),
        interleaved_f64: voc22_interleaved,
    };
    let voc22_tel = compute_latent_spectral_telemetry(&voc22_decoded).expect("vocoder 22k05");
    assert!(
        voc22_tel.max_drop_db_500hz_around_22k05 > 35.0,
        "expected >35 dB drop around 22.05k, got {}",
        voc22_tel.max_drop_db_500hz_around_22k05
    );
}

#[test]
fn trapezoidal_tempo_map_matches_closed_form_integral() {
    let map = TempoAutomationMap {
        initial_bpm: 100.0,
        points: vec![
            TempoPoint {
                beat: 0.0,
                bpm: 100.0,
            },
            TempoPoint {
                beat: 16.0,
                bpm: 140.0,
            },
        ],
    };

    let t16 = beats_to_seconds(&map, 16.0).expect("beat 16");
    let exact_16 = (60.0 * 16.0 / 40.0) * (140.0_f64 / 100.0_f64).ln();
    assert!(
        (t16 - exact_16).abs() < 1e-5,
        "t16={t16} vs exact={exact_16}"
    );

    let t32 = beats_to_seconds(&map, 32.0).expect("beat 32");
    let exact_32 = exact_16 + 16.0 * 60.0 / 140.0;
    assert!(
        (t32 - exact_32).abs() < 1e-5,
        "t32={t32} vs exact={exact_32}"
    );
}

fn cosine_similarity_with_shift(
    a: &[f64],
    b: &[f64],
    shift_a: isize,
    range: std::ops::Range<usize>,
) -> f64 {
    let mut dot = 0.0;
    let mut na = 0.0;
    let mut nb = 0.0;
    for i in range {
        let ia = usize::try_from(isize::try_from(i).expect("idx fits") + shift_a)
            .expect("valid shifted idx");
        let va = a[ia];
        let vb = b[i];
        dot += va * vb;
        na += va * va;
        nb += vb * vb;
    }
    dot / (na * nb).sqrt().max(1e-18)
}

#[test]
fn zero_phase_butterworth_is_zero_phase_and_rejects_stopbands() {
    let rate = 44_100.0;
    let len = 44_100;
    let mut composite = Vec::with_capacity(len);
    let mut mid_ref = Vec::with_capacity(len);
    let mut stop_low = Vec::with_capacity(len);
    let mut stop_high = Vec::with_capacity(len);

    for i in 0..len {
        #[allow(clippy::cast_precision_loss)]
        let t = (i as f64) / rate;
        let low = 0.8 * (2.0 * PI * 50.0 * t).sin();
        let mid = 0.6 * (2.0 * PI * 1000.0 * t).sin();
        let high = 0.8 * (2.0 * PI * 9000.0 * t).sin();
        let high12k = 0.8 * (2.0 * PI * 12_000.0 * t).sin();
        composite.push(low + mid + high);
        mid_ref.push(mid);
        stop_low.push(low);
        stop_high.push(high12k);
    }

    let filtered = zero_phase_butterworth_bandpass(&composite, 150.0, 4000.0, rate);
    let interior = 4000..(len - 4000);
    let mut err_sq = 0.0;
    let mut ref_sq = 0.0;
    for i in interior.clone() {
        let d = filtered[i] - mid_ref[i];
        err_sq += d * d;
        ref_sq += mid_ref[i] * mid_ref[i];
    }
    let rel_rms_error = (err_sq / ref_sq).sqrt();
    assert!(
        rel_rms_error < 0.045,
        "expected near-zero-phase passband preservation (<0.045), rel_rms_error={rel_rms_error}"
    );

    let sim_zero = cosine_similarity_with_shift(&filtered, &mid_ref, 0, interior.clone());
    let sim_plus1 = cosine_similarity_with_shift(&filtered, &mid_ref, 1, interior.clone());
    let sim_minus1 = cosine_similarity_with_shift(&filtered, &mid_ref, -1, interior.clone());
    assert!(
        sim_zero > 0.999,
        "expected zero-lag similarity > 0.999, got {sim_zero}"
    );
    assert!(sim_zero > sim_plus1 && sim_zero > sim_minus1);

    let low_filt = zero_phase_butterworth_bandpass(&stop_low, 150.0, 4000.0, rate);
    let high_filt = zero_phase_butterworth_bandpass(&stop_high, 150.0, 4000.0, rate);
    let rms = |slice: &[f64]| -> f64 {
        #[allow(clippy::cast_precision_loss)]
        let n = slice.len() as f64;
        (slice.iter().map(|s| s * s).sum::<f64>() / n).sqrt()
    };
    let low_ratio = rms(&low_filt[interior.clone()]) / rms(&stop_low[interior.clone()]);
    let high_ratio = rms(&high_filt[interior.clone()]) / rms(&stop_high[interior]);
    assert!(low_ratio < 0.015, "50 Hz stopband ratio={low_ratio}");
    assert!(high_ratio < 0.012, "12 kHz stopband ratio={high_ratio}");
}

fn build_aperiodic_multiband_stem(duration_sec: f64, sample_rate_hz: u32, seed: u64) -> Vec<f64> {
    let rate = f64::from(sample_rate_hz);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let total = (duration_sec * rate).round() as usize;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let num_blocks = ((duration_sec * 2.0).ceil() as usize).max(1); // 0.5 s blocks

    let mut rng = seed.max(1);
    let mut gates_low = Vec::with_capacity(num_blocks);
    let mut gates_mid = Vec::with_capacity(num_blocks);
    let mut gates_high = Vec::with_capacity(num_blocks);
    for _ in 0..num_blocks {
        gates_low.push(if xorshift64(&mut rng) % 3 == 0 {
            1.0
        } else {
            0.05
        });
        gates_mid.push(if xorshift64(&mut rng) % 2 == 0 {
            1.0
        } else {
            0.05
        });
        gates_high.push(if xorshift64(&mut rng) % 5 < 2 {
            1.0
        } else {
            0.05
        });
    }

    let mut out = vec![0.0_f64; total];
    for (i, slot) in out.iter_mut().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let t = (i as f64) / rate;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let block = ((t * 2.0).floor() as usize).min(num_blocks - 1);
        let s_low = gates_low[block] * (2.0 * PI * 75.0 * t).sin();
        let s_mid = gates_mid[block] * (2.0 * PI * 650.0 * t).sin();
        let s_high = gates_high[block] * (2.0 * PI * 7500.0 * t).sin();
        *slot = (s_low + s_mid + s_high) * 0.3;
    }
    out
}

#[test]
fn correlation_recovers_positive_and_negative_lags_and_rejects_unrelated_master() {
    let rate = 44_100_u32;
    let duration_sec = 32.0;
    let arr_stem = build_aperiodic_multiband_stem(duration_sec, rate, 0xCAFE_1234_5678_9ABC);
    let tempo_map = TempoAutomationMap {
        initial_bpm: 120.0,
        points: vec![],
    };
    let clip = [ArrangementAudioClip {
        mono_samples: &arr_stem,
        sample_rate_hz: rate,
        start_beat: 0.0,
        end_beat: 64.0,
        sample_offset_seconds: 0.0,
        track_gain_linear: 1.0,
        volume_automation: &[],
        warp_markers: &[],
        is_warped: true,
        loop_on: false,
        loop_start_beat: 0.0,
        loop_end_beat: 0.0,
        start_relative_beat: 0.0,
    }];

    // Case A: Master starts with 4.75 s of leading silence before Arrangement begins (lag = +4.75 s).
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let lead_samples = (4.75 * f64::from(rate)).round() as usize;
    let mut master_pos_lag = vec![0.0_f64; lead_samples];
    master_pos_lag.extend_from_slice(&arr_stem);
    let (r_pos, bands_pos) =
        compute_master_arrangement_correlation(&master_pos_lag, rate, &tempo_map, &clip, &[])
            .expect("positive lag correlation");
    assert!(
        (bands_pos.optimal_lag_seconds - 4.75).abs() <= 0.26,
        "expected lag near +4.75s, got {}",
        bands_pos.optimal_lag_seconds
    );
    assert!(r_pos > 0.92, "expected r_pos > 0.92, got {r_pos}");
    assert!(bands_pos.band1_low_20_150hz > 0.90);
    assert!(bands_pos.band2_mid_150_4000hz > 0.90);
    assert!(bands_pos.band3_high_4000_16000hz > 0.90);

    // Case B: Master trims the first 8.25 s of Arrangement (lag = -8.25 s).
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let trim_samples = (8.25 * f64::from(rate)).round() as usize;
    let master_neg_lag = &arr_stem[trim_samples..];
    let (r_neg, bands_neg) =
        compute_master_arrangement_correlation(master_neg_lag, rate, &tempo_map, &clip, &[])
            .expect("negative lag correlation");
    assert!(
        (bands_neg.optimal_lag_seconds - (-8.25)).abs() <= 0.26,
        "expected lag near -8.25s, got {}",
        bands_neg.optimal_lag_seconds
    );
    assert!(r_neg > 0.90, "expected r_neg > 0.90, got {r_neg}");

    // Case C: Substituted unrelated Master with independent aperiodic envelope schedule -> low R_global.
    let unrelated = build_aperiodic_multiband_stem(duration_sec, rate, 0xDEAD_BEEF_CAFE_BABE);
    let (r_fake, _) =
        compute_master_arrangement_correlation(&unrelated, rate, &tempo_map, &clip, &[])
            .expect("unrelated correlation");
    assert!(
        r_fake < 0.30,
        "expected substituted master to fail correlation (<0.30), got {r_fake}"
    );
}

fn flac_crc8(data: &[u8]) -> u8 {
    let mut crc = 0_u8;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            crc = if (crc & 0x80) != 0 {
                (crc << 1) ^ 0x07
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn flac_crc16(data: &[u8]) -> u16 {
    let mut crc = 0_u16;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if (crc & 0x8000) != 0 {
                (crc << 1) ^ 0x8005
            } else {
                crc << 1
            };
        }
    }
    crc
}

#[test]
fn decoder_supports_minimal_flac_container() {
    let block_samples = 192_u64;
    let mut flac = Vec::with_capacity(64);
    flac.extend_from_slice(b"fLaC");
    // Last metadata block (STREAMINFO = 0, len = 34)
    flac.push(0x80);
    flac.extend_from_slice(&[0x00, 0x00, 0x22]);

    // STREAMINFO (34 bytes)
    flac.extend_from_slice(&192_u16.to_be_bytes()); // min_block_size
    flac.extend_from_slice(&192_u16.to_be_bytes()); // max_block_size
    flac.extend_from_slice(&[0x00, 0x00, 0x00]); // min_frame_size
    flac.extend_from_slice(&[0x00, 0x00, 0x00]); // max_frame_size
    let packed: u64 = (44_100_u64 << 44) | (15_u64 << 36) | block_samples;
    flac.extend_from_slice(&packed.to_be_bytes());
    flac.extend_from_slice(&[0_u8; 16]); // MD5 unset

    // Frame header: 44100 Hz (0x9), 192 samples (0x1), 1 ch (0x0), 16 bps (0x4 => 0x08), frame 0
    let mut frame = vec![0xFF, 0xF8, 0x19, 0x08, 0x00];
    frame.push(flac_crc8(&frame));
    // Subframe constant (header 0x00 + i16 BE 0x1234)
    frame.push(0x00);
    frame.extend_from_slice(&0x1234_i16.to_be_bytes());
    let crc16 = flac_crc16(&frame);
    frame.extend_from_slice(&crc16.to_be_bytes());
    flac.extend_from_slice(&frame);

    let decoded = decode_audio_bytes(&flac, AudioContainerHint::Auto).expect("decode minimal flac");
    assert_eq!(decoded.format.sample_rate_hz, 44_100);
    assert_eq!(decoded.format.channels, 1);
    assert_eq!(decoded.format.total_frames, 192);

    // Appending a second FLAC frame whose frame header CRC8 + footer CRC16 are valid,
    // but whose subframe header (0x3E = reserved type) triggers Symphonia DecodeError,
    // must fail loudly instead of silently returning a partial hash of frame 0 only.
    let mut bad_flac = flac;
    let mut bad_frame = vec![0xFF, 0xF8, 0x19, 0x08, 0x01]; // frame 1
    bad_frame.push(flac_crc8(&bad_frame));
    bad_frame.push(0x3E); // reserved/invalid subframe type -> DecodeError
    bad_frame.extend_from_slice(&0x1234_i16.to_be_bytes());
    let bad_crc16 = flac_crc16(&bad_frame);
    bad_frame.extend_from_slice(&bad_crc16.to_be_bytes());
    bad_flac.extend_from_slice(&bad_frame);
    let err = decode_audio_bytes(&bad_flac, AudioContainerHint::Auto)
        .expect_err("corrupted FLAC subframe packet must fail decoding immediately");
    assert!(
        matches!(err, DspExtractorError::UnsupportedOrMalformedContainer(_)),
        "unexpected error variant: {err:?}"
    );
}

#[test]
fn correlation_projects_midi_events_and_warp_markers() {
    let rate = 44_100_u32;
    let stem = build_aperiodic_multiband_stem(8.0, rate, 0x9988_7766_5544_3322);
    let tempo_map = TempoAutomationMap {
        initial_bpm: 120.0,
        points: vec![],
    };
    let warp_markers = [
        WarpMarkerPoint {
            beat_time: 0.0,
            sec_time: 0.0,
        },
        WarpMarkerPoint {
            beat_time: 16.0,
            sec_time: 8.0,
        },
    ];
    let clip = [ArrangementAudioClip {
        mono_samples: &stem,
        sample_rate_hz: rate,
        start_beat: 0.0,
        end_beat: 16.0,
        sample_offset_seconds: 0.0,
        track_gain_linear: 1.0,
        volume_automation: &[],
        warp_markers: &warp_markers,
        is_warped: true,
        loop_on: false,
        loop_start_beat: 0.0,
        loop_end_beat: 0.0,
        start_relative_beat: 0.0,
    }];
    let midi_events = [
        LocalMidiActivityEvent {
            track_index: 1,
            start_beat: 1.0,
            duration_beats: 2.0,
            midi_note: 36,
            velocity: 110.0,
            track_volume_linear: 0.5,
        },
        LocalMidiActivityEvent {
            track_index: 2,
            start_beat: 4.0,
            duration_beats: 4.0,
            midi_note: 72,
            velocity: 95.0,
            track_volume_linear: 0.4,
        },
    ];

    let (r_global, bands) =
        compute_master_arrangement_correlation(&stem, rate, &tempo_map, &clip, &midi_events)
            .expect("midi + warp correlation");
    assert!(r_global.is_finite() && r_global > 0.75);
    assert!(bands.band1_low_20_150hz.is_finite());
    assert!(bands.band2_mid_150_4000hz.is_finite());
    assert!(bands.band3_high_4000_16000hz.is_finite());
}

#[test]
fn offline_c2pa_probe_detects_generative_manifest_on_long_samples() {
    let rate = 44_100_u32;

    // 1) Short 2.5 s one-shot MUST be skipped (Ok(None)).
    let short_samples: Vec<i16> = (0..(44_100 * 5 / 2))
        .map(|i| {
            let t = f64::from(i) / f64::from(rate);
            #[allow(clippy::cast_possible_truncation)]
            let s = ((2.0 * PI * 440.0 * t).sin() * 8_000.0).round() as i16;
            s
        })
        .collect();
    let short_wav = encode_wav_i16(&short_samples, 1, rate);
    assert_eq!(
        inspect_long_sample(
            &short_wav,
            AudioContainerHint::Wav,
            Blake3Hex::from_bytes([9_u8; 32]),
            SampleCategory::Imported,
        )
        .expect("short sample inspect"),
        None
    );

    // 2) Long 9.0 s clean WAV -> Some(entry) with preexisting_c2pa_generative == false.
    let long_samples: Vec<i16> = (0..(44_100 * 9))
        .map(|i| {
            let t = f64::from(i) / f64::from(rate);
            #[allow(clippy::cast_possible_truncation)]
            let s = ((2.0 * PI * 523.25 * t).sin() * 10_000.0).round() as i16;
            s
        })
        .collect();
    let long_wav = encode_wav_i16(&long_samples, 1, rate);
    let clean_entry = inspect_long_sample(
        &long_wav,
        AudioContainerHint::Wav,
        Blake3Hex::from_bytes([10_u8; 32]),
        SampleCategory::Recorded,
    )
    .expect("long clean")
    .expect("over 8s returns Some");
    assert!(clean_entry.duration_seconds > 8.0);
    assert!(!clean_entry.preexisting_c2pa_generative);

    // 3) Long 9.0 s WAV with embedded offline C2PA generative AI manifest -> flagged true.
    let mut builder = Builder::default();
    builder.set_intent(BuilderIntent::Create(
        DigitalSourceType::TrainedAlgorithmicMedia,
    ));
    let signer = create_signer::from_keys(
        SYNTHETIC_TEST_CERT_CHAIN_PEM,
        SYNTHETIC_TEST_PRIVATE_KEY_PEM,
        SigningAlg::Ed25519,
        None,
    )
    .expect("create synthetic test signer");
    let mut source = Cursor::new(long_wav);
    let mut signed_wav = Cursor::new(Vec::new());
    builder
        .sign(signer.as_ref(), "audio/wav", &mut source, &mut signed_wav)
        .expect("embed c2pa manifest into wav");

    let signed_entry = inspect_long_sample(
        signed_wav.get_ref(),
        AudioContainerHint::Wav,
        Blake3Hex::from_bytes([11_u8; 32]),
        SampleCategory::Imported,
    )
    .expect("long c2pa signed")
    .expect("over 8s returns Some");
    assert!(signed_entry.duration_seconds > 8.0);
    assert!(signed_entry.preexisting_c2pa_generative);
}

#[test]
fn perceptual_fingerprint_survives_gain_and_lowpass_and_rejects_unrelated_audio() {
    let rate = 44_100_u32;
    let duration_sec = 8.0;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let frames = (duration_sec * f64::from(rate)).round() as usize;
    let env_stem = build_aperiodic_multiband_stem(duration_sec, rate, 0x1234_5678_9ABC_DEF0);
    let texture = generate_shaped_noise_channel(frames, f64::from(rate), 0x7788_99AA, 3.0, None);
    let base: Vec<f64> = env_stem
        .iter()
        .zip(texture.iter())
        .enumerate()
        .map(|(i, (&e, &tx))| {
            #[allow(clippy::cast_precision_loss)]
            let t = (i as f64) / f64::from(rate);
            let chord = 0.25 * (2.0 * PI * 440.0 * t).sin()
                + 0.20 * (2.0 * PI * 880.0 * t).sin()
                + 0.15 * (2.0 * PI * 1760.0 * t).sin();
            0.5 * e + tx * (0.4 + 0.6 * (2.0 * PI * 0.7 * t).sin().abs()) + chord * 0.3
        })
        .collect();
    #[allow(clippy::cast_possible_truncation)]
    let base_i16: Vec<i16> = base
        .iter()
        .map(|&s| (s * 16_000.0).clamp(-32_000.0, 32_000.0).round() as i16)
        .collect();
    let base_wav = encode_wav_i16(&base_i16, 1, rate);
    let base_decoded = decode_audio_bytes(&base_wav, AudioContainerHint::Wav).expect("base decode");
    let base_fp = compute_perceptual_fingerprint(&base_decoded).expect("base fp");

    // Simulate -14 dB attenuation + mild low-pass + quantization noise (transcode resilience).
    let attenuated = zero_phase_butterworth_bandpass(&base, 50.0, 4200.0, f64::from(rate));
    let mut rng = 0x5566_7788_u64;
    #[allow(clippy::cast_possible_truncation)]
    let degraded_i16: Vec<i16> = attenuated
        .iter()
        .map(|&s| {
            let dither = 0.001 * next_unit_signed(&mut rng);
            ((s * 0.2 + dither) * 16_000.0)
                .clamp(-32_000.0, 32_000.0)
                .round() as i16
        })
        .collect();
    let deg_wav = encode_wav_i16(&degraded_i16, 1, rate);
    let deg_decoded = decode_audio_bytes(&deg_wav, AudioContainerHint::Wav).expect("deg decode");
    let deg_fp = compute_perceptual_fingerprint(&deg_decoded).expect("deg fp");

    let sim_same = compare_perceptual_fingerprints(&base_fp, &deg_fp).expect("compare same");
    assert!(
        sim_same >= 0.85,
        "expected transcode-resilient similarity >= 0.85, got {sim_same}"
    );

    let other_env = build_aperiodic_multiband_stem(duration_sec, rate, 0xFEFE_DADA_1122_3344);
    let other_tex = generate_shaped_noise_channel(frames, f64::from(rate), 0x1122_3344, 3.0, None);
    #[allow(clippy::cast_possible_truncation)]
    let other_i16: Vec<i16> = other_env
        .iter()
        .zip(other_tex.iter())
        .map(|(&e, &tx)| {
            ((0.5 * e + tx) * 16_000.0)
                .clamp(-32_000.0, 32_000.0)
                .round() as i16
        })
        .collect();
    let other_wav = encode_wav_i16(&other_i16, 1, rate);
    let other_decoded =
        decode_audio_bytes(&other_wav, AudioContainerHint::Wav).expect("other decode");
    let other_fp = compute_perceptual_fingerprint(&other_decoded).expect("other fp");
    let sim_diff = compare_perceptual_fingerprints(&base_fp, &other_fp).expect("compare diff");
    assert!(
        sim_diff < 0.65,
        "expected unrelated similarity < 0.65, got {sim_diff}"
    );
}

fn unlooped_clip(
    mono_samples: &[f64],
    sample_rate_hz: u32,
    end_beat: f64,
) -> ArrangementAudioClip<'_> {
    ArrangementAudioClip {
        mono_samples,
        sample_rate_hz,
        start_beat: 0.0,
        end_beat,
        sample_offset_seconds: 0.0,
        track_gain_linear: 1.0,
        volume_automation: &[],
        warp_markers: &[],
        is_warped: true,
        loop_on: false,
        loop_start_beat: 0.0,
        loop_end_beat: 0.0,
        start_relative_beat: 0.0,
    }
}

#[test]
fn stem_split_detector_flags_linear_bleed_stems_and_passes_nonlinear_bus_mix() {
    let rate = 44_100_u32;
    let duration_sec = 8.0;
    let tempo_map = TempoAutomationMap {
        initial_bpm: 120.0,
        points: vec![],
    };

    // Case 1: Stem-splitter laundering (shared bleed envelope + exact linear sum).
    let shared_bleed = build_aperiodic_multiband_stem(duration_sec, rate, 0xABCD_0001_0002_0003);
    let residual_a = build_aperiodic_multiband_stem(duration_sec, rate, 0x1111_0000_0000_0001);
    let residual_b = build_aperiodic_multiband_stem(duration_sec, rate, 0x2222_0000_0000_0002);
    let stem1: Vec<f64> = shared_bleed
        .iter()
        .zip(residual_a.iter())
        .map(|(&c, &r)| 0.9 * c + 0.1 * r)
        .collect();
    let stem2: Vec<f64> = shared_bleed
        .iter()
        .zip(residual_b.iter())
        .map(|(&c, &r)| 0.9 * c + 0.1 * r)
        .collect();
    let linear_master: Vec<f64> = stem1
        .iter()
        .zip(stem2.iter())
        .map(|(&a, &b)| a + b)
        .collect();
    let split_clips = [
        unlooped_clip(&stem1, rate, 16.0),
        unlooped_clip(&stem2, rate, 16.0),
    ];
    let split_report =
        analyze_stem_split_forensics(&linear_master, rate, &tempo_map, &split_clips, 0.0)
            .expect("stem split eval")
            .expect("some report");
    assert!(
        split_report.stem_split_suspicion_score >= 0.75,
        "expected stem-split suspicion >= 0.75, got {split_report:?}"
    );

    // Case 2: Authentic independent tracks processed through non-linear master bus saturation/compression.
    let ind1 = build_aperiodic_multiband_stem(duration_sec, rate, 0xAAAA_BBBB_CCCC_DDDD);
    let ind2 = build_aperiodic_multiband_stem(duration_sec, rate, 0x9999_8888_7777_6666);
    let bus_master: Vec<f64> = ind1
        .iter()
        .zip(ind2.iter())
        .map(|(&a, &b)| ((a + b) * 4.0).tanh() * 0.4)
        .collect();
    let auth_clips = [
        unlooped_clip(&ind1, rate, 16.0),
        unlooped_clip(&ind2, rate, 16.0),
    ];
    let auth_report = analyze_stem_split_forensics(&bus_master, rate, &tempo_map, &auth_clips, 0.0)
        .expect("auth eval")
        .expect("some auth report");
    assert!(
        auth_report.stem_split_suspicion_score < 0.30,
        "expected authentic nonlinear mix suspicion < 0.30, got {auth_report:?}"
    );
}

#[test]
fn correlation_unrolls_looped_audio_clip_and_aligns_offset_arrangement_origin() {
    let rate = 44_100_u32;
    let loop_beats = 4.0;
    let bpm = 120.0;
    let loop_sec = loop_beats * 60.0 / bpm; // 2.0 s per 4-beat loop
    let loop_audio = build_aperiodic_multiband_stem(loop_sec, rate, 0x7172_7374_8182_8384);

    // Build Master starting directly at bar 9 (beat 32 = 16.0 s offset in Arrangement),
    // playing 16 iterations of the 4-beat loop (64 beats = 32.0 s total).
    let repeat_count = 16_usize;
    let mut master = Vec::with_capacity(loop_audio.len() * repeat_count);
    for _ in 0..repeat_count {
        master.extend_from_slice(&loop_audio);
    }

    let tempo_map = TempoAutomationMap {
        initial_bpm: bpm,
        points: vec![],
    };
    let clip = [ArrangementAudioClip {
        mono_samples: &loop_audio,
        sample_rate_hz: rate,
        start_beat: 32.0,
        end_beat: 96.0,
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

    let (r_global, bands) =
        compute_master_arrangement_correlation(&master, rate, &tempo_map, &clip, &[])
            .expect("looped offset correlation");
    assert!(
        r_global > 0.90,
        "expected looped clip starting at beat 32 to reach R_global > 0.90, got {r_global} (bands={bands:?})"
    );
    assert!((bands.optimal_lag_seconds - (-16.0)).abs() <= 0.5);
}

#[test]
fn unlooped_clip_respects_loop_start_warped_extrapolation_and_unwarped_seconds() {
    let rate = 44_100_u32;
    let bpm = 95.0; // Matches 0.0197368421052631568 s per 1/32th beat (0.03125)
    let stem = build_aperiodic_multiband_stem(30.0, rate, 0xCAFE_BEEF_1122_3344);
    let tempo_map = TempoAutomationMap {
        initial_bpm: bpm,
        points: vec![],
    };
    let beat32_sec = 0.03125 * 60.0 / bpm;
    let warp_markers = [
        WarpMarkerPoint {
            beat_time: 0.0,
            sec_time: 0.0,
        },
        WarpMarkerPoint {
            beat_time: 0.03125,
            sec_time: beat32_sec,
        },
    ];

    // Warped unlooped slice (beats 16..32 inside frozen WAV -> LoopStart=16, LoopOn=false)
    let master_sec_start = 16.0 * 60.0 / bpm;
    let master_sec_end = 32.0 * 60.0 / bpm;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let s0 = (master_sec_start * f64::from(rate)).round() as usize;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let s1 = (master_sec_end * f64::from(rate)).round() as usize;
    let mut master_slice = vec![0.0_f64; s0];
    master_slice.extend_from_slice(&stem[s0..s1]);

    let warped_slice_clip = [ArrangementAudioClip {
        mono_samples: &stem,
        sample_rate_hz: rate,
        start_beat: 16.0,
        end_beat: 32.0,
        sample_offset_seconds: 0.0,
        track_gain_linear: 1.0,
        volume_automation: &[],
        warp_markers: &warp_markers,
        is_warped: true,
        loop_on: false,
        loop_start_beat: 16.0,
        loop_end_beat: 32.0,
        start_relative_beat: 0.0,
    }];
    let (r_warped, _) = compute_master_arrangement_correlation(
        &master_slice,
        rate,
        &tempo_map,
        &warped_slice_clip,
        &[],
    )
    .expect("warped unlooped slice");
    assert!(
        r_warped > 0.96,
        "expected warped unlooped slice with LoopStart=16 to reach > 0.96, got {r_warped}"
    );

    // Unwarped unlooped slice (IsWarped=false -> LoopStart in seconds, e.g. 12.0 s)
    let unwarped_start_sec = 12.0;
    let clip_len_beats = 16.0;
    let clip_len_sec = clip_len_beats * 60.0 / bpm;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let u0 = (unwarped_start_sec * f64::from(rate)).round() as usize;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let u1 = ((unwarped_start_sec + clip_len_sec) * f64::from(rate)).round() as usize;
    let unwarped_master = &stem[u0..u1];
    let unwarped_clip = [ArrangementAudioClip {
        mono_samples: &stem,
        sample_rate_hz: rate,
        start_beat: 0.0,
        end_beat: clip_len_beats,
        sample_offset_seconds: 0.0,
        track_gain_linear: 1.0,
        volume_automation: &[],
        warp_markers: &warp_markers,
        is_warped: false,
        loop_on: false,
        loop_start_beat: unwarped_start_sec,
        loop_end_beat: unwarped_start_sec + clip_len_sec,
        start_relative_beat: 0.0,
    }];
    let (r_unwarped, _) = compute_master_arrangement_correlation(
        unwarped_master,
        rate,
        &tempo_map,
        &unwarped_clip,
        &[],
    )
    .expect("unwarped seconds slice");
    assert!(
        r_unwarped > 0.96,
        "expected IsWarped=false slice starting at LoopStart=12s to reach > 0.96, got {r_unwarped}"
    );
}

#[test]
fn track_and_master_volume_automation_envelopes_scale_arrangement_mix() {
    let rate = 44_100_u32;
    let bpm = 120.0;
    let beats = 32.0;
    let dur_sec = beats * 60.0 / bpm;
    let stem = build_aperiodic_multiband_stem(dur_sec, rate, 0x3344_5566_7788_99AA);
    let tempo_map = TempoAutomationMap {
        initial_bpm: bpm,
        points: vec![],
    };

    // Track gain steps from 1.0 to 0.0 at beat 16 (and Master fades out at beat 12..16).
    let track_vol_env = [(-63_072_000.0, 1.0), (12.0, 1.0), (16.0, 0.0)];
    let master_vol_env = [(-63_072_000.0, 1.0), (8.0, 1.0), (12.0, 0.25), (32.0, 0.25)];

    let mut master = stem.clone();
    for (idx, s) in master.iter_mut().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let beat = (idx as f64) / f64::from(rate) * bpm / 60.0;
        let tg = crate::correlation::eval_automation_envelope(&track_vol_env, beat, 1.0);
        let mg = crate::correlation::eval_automation_envelope(&master_vol_env, beat, 1.0);
        *s *= tg * mg;
    }

    let clip_with_env = [ArrangementAudioClip {
        mono_samples: &stem,
        sample_rate_hz: rate,
        start_beat: 0.0,
        end_beat: beats,
        sample_offset_seconds: 0.0,
        track_gain_linear: 0.0,
        volume_automation: &track_vol_env,
        warp_markers: &[],
        is_warped: true,
        loop_on: false,
        loop_start_beat: 0.0,
        loop_end_beat: beats,
        start_relative_beat: 0.0,
    }];
    let (r_with_env, _) = compute_master_arrangement_correlation_with_master_automation(
        &master,
        rate,
        &tempo_map,
        &clip_with_env,
        &[],
        1.0,
        &master_vol_env,
    )
    .expect("automated mix correlation");
    assert!(
        r_with_env > 0.97,
        "expected automated track+master correlation > 0.97, got {r_with_env}"
    );
}
