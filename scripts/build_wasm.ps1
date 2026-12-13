# VeriDAW — reproducible, path-scrubbed WebAssembly bundle build (Windows PowerShell 5.1+).
#
# OPSEC: rustc embeds absolute source paths of every dependency in panic location strings.
# This script remaps all host-specific prefixes (user profile, Cargo home, rustup home, workspace)
# to neutral virtual roots via `--remap-path-prefix`, so the published `.wasm` never contains a
# local filesystem path or user name. No local path is hard-coded here: all prefixes are resolved
# from the environment at build time.
#
# Usage (from `veridaw-public/`):  powershell -ExecutionPolicy Bypass -File scripts\build_wasm.ps1

$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE '.rustup' }

# rustc applies the LAST matching remapping: generic prefixes first, most specific last.
$flags = @(
    '--cfg', 'getrandom_backend="wasm_js"',
    "--remap-path-prefix=$($env:USERPROFILE)=/home/build",
    "--remap-path-prefix=$rustupHome=/rustup",
    "--remap-path-prefix=$cargoHome=/cargo",
    "--remap-path-prefix=$workspace=/veridaw"
)
# CARGO_ENCODED_RUSTFLAGS (0x1F-separated) preserves spaces/quotes in each flag verbatim.
$env:CARGO_ENCODED_RUSTFLAGS = ($flags -join [char]0x1F)

Push-Location $workspace
try {
    cargo build --release -p wasm-verifier --target wasm32-unknown-unknown
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }

    $targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $workspace 'target' }
    $wasm = Join-Path $targetDir 'wasm32-unknown-unknown\release\wasm_verifier.wasm'
    wasm-bindgen --target web --no-typescript --out-dir (Join-Path $workspace 'web-static\pkg') $wasm
    if ($LASTEXITCODE -ne 0) { throw "wasm-bindgen failed ($LASTEXITCODE)" }

    # Fail-fast OPSEC gate on the produced binary.
    $bundle = Join-Path $workspace 'web-static\pkg\wasm_verifier_bg.wasm'
    $text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($bundle))
    $leaks = [regex]::Matches($text, '(?i)[a-z]:\\users\\|[a-z]:/users/|\\\.cargo\\|\\\.rustup\\').Count
    if ($leaks -gt 0) { throw "OPSEC: $leaks local path(s) still embedded in $bundle" }
    Write-Host ("OK wasm_verifier_bg.wasm = {0} bytes, 0 local path" -f (Get-Item $bundle).Length)
}
finally {
    Pop-Location
    Remove-Item Env:\CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
}
