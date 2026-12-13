# Security Policy — VeriDAW

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `1.1.x` | Yes | Current release (`CraftDesignation` 4-tier model, anti-cheat hardening, hybrid Ed25519 + SLH-DSA) |
| `1.0.x` | Security fixes | Initial public release (`v1.0.0`) |

## Threat Model & Air-Gap Guarantees

- **100% Client-Side Execution**: Both `veridaw-cli` and the browser WebAssembly verifier (`wasm-verifier`) execute strictly locally without network transport dependencies (`Cargo.lock` verified automatically by `cargo test -p cli-auditor --test airgap_and_opsec_gates`).
- **Zero Audio / MIDI Exfiltration**: Only compact, irreversible digests (`ForensicDigest`) are produced; raw PCM audio, MIDI notes, track names, and local filesystem paths are never serialized into digests or certificates.
- **No Telemetry / No Cookies**: `https://veridaw.org` serves strictly static assets with strict CSP (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'`), zero cookies, and zero browser storage.

## Reporting a Vulnerability

Please report security issues, cryptographic findings, or forensic bypasses privately to:

- **Security Contact**: `security@veridaw.org`
- **RFC 9116 Policy**: `https://veridaw.org/.well-known/security.txt`

Please do **not** open public GitHub issues for unpatched cryptographic bypasses or security vulnerabilities. Include minimal reproduction steps or a synthetic test fixture when reporting a finding.
