/*
 * VeriDAW Tap — Ableton Live Object Model (LOM) Companion Script (v0.1)
 *
 * Attach inside a Max for Live device `[js veridaw_tap_lom.js]` placed on the Main/Master track
 * of the default Live Set template to feed transport continuity (`is_playing`, `tempo`,
 * `current_song_time`) to the passive `veridaw-tap-dsp` witness accumulator during normal work
 * and offline audio exports.
 *
 * Zero network I/O, zero audio modification, zero file path leakage.
 */

autowatch = 1;
inlets = 1;
outlets = 2; // outlet 0: JSON/control telemetry dict; outlet 1: status message

var liveSet = null;
var transportState = {
  is_playing: 0,
  tempo: 120.0,
  current_song_time: 0.0,
  last_song_time: -1.0,
  jump_events: 0,
  sample_blocks: 0
};

function bang() {
  initLom();
  pollTransport();
}

function initLom() {
  if (typeof LiveAPI === "undefined") {
    outlet(1, "veridaw_tap_lom: LiveAPI unavailable outside Max for Live");
    return;
  }
  if (liveSet === null) {
    liveSet = new LiveAPI(null, "live_set");
  }
}

function pollTransport() {
  if (liveSet === null) {
    return;
  }
  var playing = Number(liveSet.get("is_playing")) || 0;
  var tempo = Number(liveSet.get("tempo")) || 120.0;
  var songTime = Number(liveSet.get("current_song_time")) || 0.0;

  if (playing === 1 && transportState.last_song_time >= 0.0) {
    var delta = songTime - transportState.last_song_time;
    if (delta < -0.05 || delta > 4.0) {
      transportState.jump_events += 1;
    }
  }
  transportState.is_playing = playing;
  transportState.tempo = tempo;
  transportState.current_song_time = songTime;
  transportState.last_song_time = songTime;
  transportState.sample_blocks += 1;

  outlet(
    0,
    "transport",
    playing,
    tempo,
    songTime,
    transportState.jump_events,
    transportState.sample_blocks
  );
}

function reset_session() {
  transportState.last_song_time = -1.0;
  transportState.jump_events = 0;
  transportState.sample_blocks = 0;
  outlet(1, "veridaw_tap_lom: session reset");
}
