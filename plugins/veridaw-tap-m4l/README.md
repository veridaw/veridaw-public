# VeriDAW Tap Companion (`veridaw-tap-dsp` + Max for Live LOM)

`VeriDAW Tap` is the zero-click passive Master Bus witness architecture for producers on **macOS (AU/VST3/CLAP/M4L)** and **Windows (VST3/CLAP/M4L)** who want direct **GOLD** certification on 100 % MIDI/VST projects with zero manual track-freezing.

## Components
- **`crates/veridaw-tap-dsp`** (`#![forbid(unsafe_code)]`, air-gapped): Pure-Rust block accumulator (`TapStreamRecorder`) ready to embed inside `nih-plug` (VST3 / AU / CLAP) or native Max externals. Computes compact `veridaw.tap.v0.1` `.vdawtap` JSON witnesses (`< 8 KiB`) and writes them atomically (`write_witness_atomic`).
- **`veridaw_tap_lom.js`**: Generic Max for Live `LiveAPI` transport watcher (`is_playing`, `tempo`, `current_song_time`) for Ableton Live 10/11/12 templates.
- **Verification**: Both `veridaw-cli audit --tap-file <witness.vdawtap>` (auto-detected if present in the project or master folder) and `veridaw.org` (`BrowserProjectSession::set_tap_witness_json`) validate the `.vdawtap` digest and cross-check its 3-band `log-RMS` envelope against the mastered `.wav`/`.flac`/`.aiff`.
