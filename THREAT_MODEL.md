# VeriDAW Threat Model & Security Boundaries

> *Honest, engineering-grade specification of what VeriDAW proves cryptographically, what its zero-upload forensic heuristics detect, and where physical or offline-client trust boundaries lie.*  
> *Version française synthétique ci-dessous.*

---

## 1. Threat Model & Design Philosophy (EN)

VeriDAW was built under a strict **Zero-Upload / Zero-Server Verification** constraint: unreleased DAW project files (`.als`, MIDI clips, raw stems, track names, plugin parameters) never leave the artist's machine, and public verification runs 100% offline in browser WebAssembly (`wasm32-unknown-unknown`) or via `veridaw-cli` with zero network crates (`Cargo.lock` audited automatically).

Because **no verifier should overclaim what mathematics actually guarantees**, this document explicitly separates cryptographic guarantees, deterministic forensic bindings, and fundamental offline limits.

---

## 2. What VeriDAW Cryptographically Proves

1. **Exact Audio Integrity (`pcm_audio_blake3`)**
   - Decoded canonical `f64` PCM samples (domain-separated with `VERIDAW-PCM-V1\0`, sample rate, and channel count) are hashed with `BLAKE3` in streaming mode.
   - Any corrupted audio packet fails decoding immediately (no silent packet skipping).
   - Altering **1 single bit** of decoded PCM causes an immediate digest mismatch in `cli-auditor` and `wasm-verifier`.
2. **Authority Authenticity & Post-Quantum Hybrid Signatures (`Ed25519` + `SLH-DSA-SHA2-128s`)**
   - Certificates (`org.veridaw.audit`), static revocation indexes (`status_index.signed.json`), and salted registries (`plugins_registry.bin`) are countersigned with strict `Ed25519` (`VerifyingKey::verify_strict`) over recursively sorted canonical JSON bytes.
   - Artifacts issued or republished with post-quantum protection use NIST FIPS 205 stateless hash-based `SLH-DSA-SHA2-128s`.
   - **Anti-Downgrade Commitment**: `CertificatePayload`, `StaticRevocationIndexPayload`, and `PluginsRegistryPayload` support committing `pq_authority_key_id` inside the signed canonical payload itself. Stripping `pq_*` fields on a PQ-committed artifact or pinned Strate B file triggers an explicit rejection (`post-quantum downgrade detected`) rather than silently falling back to `Ed25519` alone.
   - **Exception for Compact URL/QR `#v1=` Links**: URL hash links omit the ~7.8 KB `SLH-DSA` signature field to fit QR/URL budgets; the WASM verifier enforces that PQ-committed compact links only pass PQ attestation when corroborated by a matching certificate entry inside a verified PQ-signed `status_index.signed.json`.
3. **Deterministic Audit Reproducibility (`reproducible_core_blake3`)**
   - Running the open-source extractor (`veridaw-cli` or `wasm-verifier`) multiple times across runs or architectures produces an identical canonical `reproducible_core_blake3` digest (invariant to clock timestamps, directory traversal order, and 1-2 ULP float drift).
4. **C2PA Envelope vs Authoritative Payload (`c2pa_envelope_valid`)**
   - Embedded certificates live inside C2PA JUMBF custom assertion `org.veridaw.audit` and remain cryptographically verified via VeriDAW's pinned Authority keys plus live `pcm_audio_blake3`, regardless of external X.509 C2PA trust-list membership.
   - In addition, `cli-auditor` and `wasm-verifier` inspect and report the outer C2PA store cryptographic integrity (`c2pa_envelope_valid` / `c2pa_validation_state`), flagging tampered outer C2PA manifests or mismatched data/claim hashes.

---

## 3. Known Limitations & Honest Attack Surfaces

### A. Client-Side `ForensicDigest` Manipulation (The Open-Source Offline Trade-off)
- **Attack**: Because `veridaw-cli` and `wasm-verifier` execute locally on the user's machine and output a plaintext `ForensicDigest` JSON (~15 KB), a dishonest user can manually edit fields in that JSON (for instance inflating correlation values or falsifying backup counts) before requesting certification.
- **Why this happens**: By design, VeriDAW never uploads your `.als` project or raw audio stems to a remote server. Without a remote Trusted Execution Environment or full-project upload, any open-source local extractor can have its JSON output hand-edited.
- **Cryptographic Countermeasure (Zero-Upload Accountability)**: Every issued `SignedCertificateRecord` binds:
  - `pcm_audio_blake3` (the exact published audio master),
  - `als_project_tree_blake3` (the project tree commitment), and
  - `digest_canonical_blake3` (the submitted digest).
  In any third-party dispute, label check, or random audit, **re-running `veridaw-cli` offline on the artist's actual project folder must reproduce the sealed `digest_canonical_blake3` / `reproducible_core_blake3`**. If it does not match, fraud is mathematically proven and the certificate ID is revoked in `status_index.signed.json`.

### B. `VeriDAW Tap v0.1` (`.vdawtap`) Trust Boundary
- **Current status**: `VeriDAW Tap v0.1` computes envelope witnesses locally inside the DAW master bus during offline/realtime pass without a hardware enclave or host-signed session attestation.
- **Implication**: A determined attacker can forge a synthetic `.vdawtap` JSON or route pre-generated AI audio through an empty DAW master bus. Basic zero-origin DAW heuristics veto empty-project replays, while hardware/TPM or signed-host attestation remains an explicit future milestone rather than a claimed v0.1 property.

### C. Human Re-Performance & External Hardware Recording
- **Fundamental boundary**: If a human composer generates an idea externally (including with an unverified AI tool) and then manually re-performs, re-programs notes in a DAW across multiple backup sessions, or records acoustic/analog hardware playing it from scratch, **no purely offline DAW forensic analyzer can mathematically distinguish manual human re-performance from original human inspiration**.
- VeriDAW certifies **verifiable DAW authorship evidence and acoustic/structural correspondence**, not a magical claim of mind-reading.

### D. Heuristics & Private Registry Separation (Anti-Oracle Boundary)
- Scoring weights, thresholds, and salted `BLAKE3` plugin classifications (`Strate B`) reside outside the open-source analyzer to slow oracle tuning against automated detection rules. Heuristic checks evolve independently via retroactive scans without invalidating `reproducible_core_blake3` commitments.

---

## 4. Responsible Disclosure (`security@veridaw.org`)

- Cryptographic bypasses, parser panics, downgrade vectors, and OPSEC leaks in `veridaw-public/` are actively welcomed at **`security@veridaw.org`**.
- Please include exact reproduction inputs (sample `.als`/WAV/JSON fixtures) and avoid submitting copyrighted third-party commercial tracks.

---

## Modèle de Menace & Limites Honnêtes (FR)

**VeriDAW** repose sur un choix architectural strict : **zéro envoi de vos projets `.als`, pistes MIDI ou stems audio**, avec vérification 100 % locale en navigateur WebAssembly ou CLI Rust (`#![forbid(unsafe_code)]`, 0 crate réseau).

1. **Ce qui est prouvé cryptographiquement** :
   - **Intégrité audio au bit près** (`pcm_audio_blake3`) : toute trame corrompue échoue immédiatement au décodage (zéro paquet sauté en silence) et 1 seul bit PCM modifié brise le sceau `C2PA` + `org.veridaw.audit`.
   - **Résistance anti-downgrade Post-Quantique** : les certificats et artefacts Strate B engagés sur `pq_authority_key_id` imposent la vérification stricte `SLH-DSA-SHA2-128s` (FIPS 205) en plus d'`Ed25519` ; les liens compacts QR `#v1=` n'obtiennent le statut PQ que s'ils sont confirmés par une entrée correspondante dans `status_index.signed.json`.
   - **Intégrité de l'enveloppe C2PA** : `cli-auditor` et `wasm-verifier` contrôlent également l'état cryptographique de l'enveloppe C2PA externe (`c2pa_envelope_valid`).
2. **Limites assumées du mode Zéro-Upload** :
   - **Falsification locale du JSON `ForensicDigest`** : un fraudeur exécutant le client open source sur son poste peut éditer le JSON avant demande de certification. La parade est le **contre-audit contradictoire** : le certificat scelle `als_project_tree_blake3` et `digest_canonical_blake3` ; en cas de litige ou de contrôle aléatoire, la ré-exécution sur le vrai dossier Ableton doit reproduire exactement le condensat, sous peine de révocation publique dans `status_index.signed.json`.
   - **`VeriDAW Tap v0.1`** : témoin déclaratif utile contre les fraudes accidentelles et les pistes non gelées, mais non protégé contre une falsification volontaire sans enclave matérielle.
   - **Ré-enregistrement / ré-interprétation humaine** : aucun analyseur purement hors ligne ne peut distinguer mathématiquement un morceau ré-enregistré et automations rejouées intégralement à la main d'une composition originale.
