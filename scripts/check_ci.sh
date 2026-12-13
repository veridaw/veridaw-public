#!/usr/bin/env bash
set -euo pipefail

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p wasm-verifier --target wasm32-unknown-unknown
node --check web-static/app.js
node --check web-static/i18n.js
