# VeriDAW Tap — Zero-Click Master Bus Witness Architecture (Draft v0.1)

> **Status**: Public Architecture Specification (RFC) — Offline, Zero-Server, Open Format  
> **Target Surface**: Ableton Max for Live (`.amxd`) + Cross-DAW VST3 / AU / CLAP (`nih-plug` / Rust)

## 1. Problem Statement
Modern music production frequently relies on virtual instruments (`VST3`/`AU`), Max for Live sequencers, and non-freezable Send/Return master chains (`Reverb`, `Delay`, bus compression). Requiring producers to duplicate their project, freeze every track, and re-export stems creates friction and fails to capture Send/Return routing in a single freeze pass.

**VeriDAW Tap** eliminates manual track-freezing completely by placing an ultra-lightweight, passive witness plugin at the end of the Master Bus (or pre-limiter print bus) inside the producer's default DAW template.

## 2. Design Principles
1. **Zero Audio Modification**: Sample-accurate unity-gain bypass (`out[i] = in[i]`). Zero latency, zero coloration, zero CPU DSP overhead.
2. **Zero UI Friction**: No buttons to press before or after bouncing. When the DAW runs an offline export or real-time render pass, Tap passively records deterministic time-aligned audio & transport telemetry.
3. **Zero Network / Zero Cloud**: Air-gapped sidecar writer producing a compact local witness artifact (`.vdawtap`, JSON/CBOR `< 8 KiB`) alongside the DAW project or render folder.
4. **Local-Only Security**: No external keys or track titles written into the public certificate; only compact cryptographic & acoustic invariants compatible with `forensic-types`.

## 3. Proposed `.vdawtap` Sidecar Schema (`v0.1`)
```json
{
  "schema_version": "veridaw.tap.v0.1",
  "host_app": "Ableton Live",
  "plugin_format": "M4L | VST3 | AU | CLAP",
  "session_nonce_hex": "32-byte random per render pass",
  "sample_rate_hz": 48000,
  "duration_sec": 128.0,
  "render_mode": "offline_bounce | realtime_play",
  "transport_fingerprint": {
    "bpm_min": 126.0,
    "bpm_max": 126.0,
    "beat_span_total": 268.8,
    "daw_playhead_continuity_ratio": 1.0
  },
  "chained_window_hashes": {
    "window_sec": 4.0,
    "hash_alg": "blake3",
    "quantized_pcm_root_blake3": "hex-64",
    "window_rms_db": [-14.2, -11.8, -8.5]
  },
  "log_rms_envelope": {
    "hop_ms": 20,
    "bands": 3,
    "digest_blake3": "hex-64"
  }
}
```

## 4. Verification Integration (`cli-auditor` & `wasm-verifier`)
During audit (`veridaw-cli audit` or `veridaw.org` Studio WASM):
1. The auditor detects `*.vdawtap` in the project directory or render folder.
2. The quantized window envelope and `log_rms_envelope` from `.vdawtap` are cross-checked against the submitted master WAV/FLAC (supporting gentle post-mastering loudness trim or dither).
3. Transport continuity (`daw_playhead_continuity_ratio`, zero timeline jumps) and session chronology (`Backup/` `.als` `PointeeId` history + active plugin registry) corroborate that the render originated natively inside the DAW.
4. Eligible sessions can then achieve `GOLD` without manual freezing or stem exports.

## 5. Threat Model & Tamper Resistance (High-Level)
- **Replay / Swap Attack**: A static `.vdawtap` from Track A cannot pass verification against Master B because `chained_window_hashes` and the 3-band `log_rms_envelope` are tightly bound to the acoustic waveform envelope and BPM timeline.
- **Standalone Post-Render Forgery**: Re-wrapping an external AI WAV inside a real DAW master export fails structural corroboration when `Backup/` edit phylogeny (`PointeeId` continuity) and MIDI/plugin composition signals are missing or trivial.
- **Anti-Oracle Discipline**: Exact scoring thresholds, multi-band tolerance curves, and witness weighting remain outside the open-source client and reside strictly in the verifying authority.
