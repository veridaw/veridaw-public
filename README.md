# VeriDAW

[![VeriDAW — AI or Human? Prove It Offline](https://veridaw.org/assets/og-veridaw.png?v=20261214)](https://veridaw.org)

**Offline Zero-Knowledge Forensic Audit & C2PA Human Authenticity Certification for DAW Projects (Ableton Live 10, 11, 12)**

- **Live Offline Portal (Browser WASM)**: [`https://veridaw.org`](https://veridaw.org)
- **Certified Works Showcase**: [`https://veridaw.com`](https://veridaw.com)
- **YouTube Launch Films (48s, 0% AI)**: [Channel `@veridaw`](https://www.youtube.com/@veridaw) · [English (16:9)](https://youtu.be/tbJOAfDrU5g) · [Français (16:9)](https://youtu.be/FnJgJexUaXs)
- **Bluesky**: [`@veridaw.org`](https://bsky.app/profile/veridaw.org)
- **Security & Threat Model**: [`THREAT_MODEL.md`](THREAT_MODEL.md) (cryptographic guarantees, zero-upload trade-offs & counter-audit protocol)
- **Defensive Whitepaper (CERN Zenodo DOI)**: [`10.5281/zenodo.25152156`](https://doi.org/10.5281/zenodo.25152156)
- **Software Heritage Archive (SWHID)**: [`swh:1:snp:74ceb2c36a9beed6ce5ccc491287cbc536e53f85`](https://archive.softwareheritage.org/swh:1:snp:74ceb2c36a9beed6ce5ccc491287cbc536e53f85)
- **Licenses**: `GNU AGPL-3.0-only` (code) · [`DATABASE_LICENSE.txt`](DATABASE_LICENSE.txt) (Strate B salted registry)

> *Version française ci-dessous / English overview first.*

---

## Overview (EN)

**VeriDAW** is an offline, zero-knowledge, zero-server forensic audit and C2PA cryptographic certification ecosystem (`org.veridaw.audit`) designed to verify the human authorship and structural provenance of Ableton Live 10, 11, and 12 music projects.

- **100% Air-Gapped Client (`cli-auditor`)**: No network crates (`Cargo.lock` verified automatically), no telemetry uploads, no account required. Only a compact zero-knowledge `ForensicDigest` (~15 KB canonical JSON) is produced — never your MIDI notes, PCM audio, local file paths, or track names.
- **Rust-Native DSP & Memory Safety (`#![forbid(unsafe_code)]`)**: Pure Rust `f64` signal processing (`symphonia`, `realfft`, zero-phase 4th-order Butterworth filter banks, trapezoidal Tempo mapping, Welch spectral telemetry, BWF `bext`, C2PA JUMBF sealing).
- **WebAssembly Verification Portal (`web-static/`)**: Static client-side verification of C2PA-sealed WAV/FLAC masters via `wasm32-unknown-unknown` on `https://veridaw.org`.
- **4-Tier Craft & AI Assistance Balance (`CraftDesignation`)**: VeriDAW fairly differentiates **100% Pure Human Craft** (`GOLD`/`SILVER`/`BRONZE`), **Human Craft + Technical Mixing/Automation Assist** (`GOLD` eligible, transparently labeled without penalizing workflow helpers or legitimate audio samples), **Co-Assisted Composition** (harmonic/MIDI co-composition tools, capped at `SILVER`/`BRONZE` when materially edited by the human), and **Autonomous AI Rejected** (hard veto, including anti-cheat detection across deleted `Backup/` snapshots, auxiliary MIDI routing, and synthetic batch imports).

### System Requirements, Limits & Benchmarks (EN)

- **Minimum Software**: Ableton Live **10, 11, or 12** (Windows/macOS); lossless Master export (`.wav`, `.flac`, `.aiff`); modern 64-bit browser (`Chrome/Edge/Brave >= 100`, `Firefox >= 105`, `Safari >= 16.4`) for Airplane Mode WebAssembly, or `veridaw-cli` (64-bit) for heavy sessions (`> 800 MB`, `> 256` backups, or `96 kHz`).
- **Minimum Hardware**:
  - Verification only (track/certificate): **4 GB RAM** (`< 1–3 s`).
  - Browser WASM Studio: **8 GB RAM / 4-core CPU** minimum (projects `<= 500 MB`), **16 GB RAM** recommended (`<= 800 MB` / `~12–15` frozen tracks; `wasm32` uses 32-bit linear addressing).
  - Native `veridaw-cli` (64-bit): **16–32 GB RAM** recommended for heavy projects (`> 800 MB` / `24+` tracks).
- **Measured Reference Benchmarks** (`Ryzen 9 9950X3D`, `32 GB RAM`, 48 kHz 16-bit stereo WAVs):
  - Light (`164.8 MB`, 4 frozen tracks, 3 min, 5 backups): CLI **`8.6 s`** (`1.46 GB` peak RAM) · Chrome WASM **`19.7 s`** (`preflight` `0.03–0.51 s`).
  - Studio (`571.3 MB`, 12 frozen tracks, 4 min, 15 backups): CLI **`29.8 s`** (`2.65 GB` peak RAM) · Chrome WASM `~55–75 s`.
  - Heavy (`1,098.7 MB`, 24 frozen tracks, 4 min, 30 backups): CLI **`60.1 s`** (`3.70 GB` peak RAM — use `veridaw-cli` 64-bit).
- **Scientific Reproducibility Guarantee**: Re-running an audit multiple times on the same project and master yields an identical `reproducible_core_blake3` commitment across timestamps and between native `veridaw-cli` and browser `wasm-verifier` (canonical ordering, locale-independent sorting, and `1–2 ULP` cross-target float quantization).
- **Zero-Risk Quick Test (Unimportant Sketch / Demo Kit)**: You do not need to upload or risk unreleased music—test first in Airplane Mode on a 30-second draft or use the neutral `web-static/data/veridaw_demo_sandbox_kit.zip` (~6.6 MB, 3 frozen stems + 5 backups + stereo master) to verify bit-identical reproducibility locally.

### Quick Start (`veridaw-cli` & Verification Gates)

```bash
# 1. Verify air-gap Cargo.lock, zero OPSEC/path leaks, and Strate B Ed25519/SLH-DSA signatures
cargo test -p cli-auditor --test airgap_and_opsec_gates

# 2. Run the full workspace test suite
cargo test --workspace

# 3. Pre-check an Ableton Live project folder in read-only mode (never alters .als files)
cargo run --release -p cli-auditor -- preflight /path/to/ProjectFolder/song.als

# 4. Run an offline forensic audit (local digest JSON only, zero audio/MIDI uploaded)
cargo run --release -p cli-auditor -- audit /path/to/ProjectFolder/song.als --master /path/to/master.wav --out digest.json
```

### Workspace Structure (`veridaw-public/`)

- `crates/forensic-types` — Immutable host-agnostic data contracts & canonical JSON serialization (`native` + `wasm32`).
- `crates/adapter-ableton` — Streaming XXE-safe & GZIP-bounded (<= 512 MiB) Ableton Live 10/11/12 parser.
- `crates/dsp-extractor` — Pure-Rust DSP correlation, Welch telemetry (32 `f32` scalars), BWF `bext`, and C2PA inspection.
- `crates/cli-auditor` — Offline CLI tool generating `ForensicDigest` and C2PA JUMBF-sealed master copies.
- `crates/wasm-verifier` & `web-static/` — Browser WebAssembly verifier and static Cloudflare Pages portal.
- `data/` — Protected salted BLAKE3 plugin registry (`plugins_registry.json` / `.bin`).

### Licensing Notice

- **Software Source Code**: Licensed strictly under **`GNU AGPL-3.0-only`** with mandatory **Section 7** additional terms (see [`LICENSE`](LICENSE)), including attribution preservation, prohibition of unofficial `"org.veridaw.audit"` claims, and trademark/domain/key exclusions.
- **Plugin Registry Database (`data/plugins_registry.*`)**: Expressly **excluded** from GNU AGPLv3 and protected independently under copyright (Art. L112-3 CPI) and the *sui generis* database right (Art. L341-1 to L343-7 CPI / EU Directive 96/9/EC). See [`DATABASE_LICENSE.txt`](DATABASE_LICENSE.txt).
- **Trademark Notice**: VeriDAW is an independent open-source project and is not affiliated with, sponsored by, or endorsed by Ableton AG. "Ableton" and "Ableton Live" are trademarks of Ableton AG, used solely to describe software compatibility.

---

## Présentation (FR)

**VeriDAW** est un écosystème hors ligne, à divulgation nulle (*Zero-Knowledge*) et sans serveur dynamique d'audit forensique rétroactif et de certification cryptographique C2PA (`org.veridaw.audit`) pour les projets Ableton Live 10, 11 et 12.

- **Client 100 % hors réseau (`cli-auditor`)** : aucune dépendance réseau dans `Cargo.lock` (test automatisé bloquant), aucun envoi d'audio PCM, de notes MIDI, de noms de pistes ou de chemins locaux. Seul un condensat canonique irréversible `ForensicDigest` (~15 Ko) est produit.
- **Portail WebAssembly statique (`https://veridaw.org`)** : vérification locale dans le navigateur des masters WAV/FLAC scellés en C2PA.
- **Équilibre à 4 niveaux (`CraftDesignation`)** : distinction juste entre **100 % Pur Artisanal Humain** (éligible OR/ARGENT/BRONZE), **Artisanal + Assistance Technique / Automatisation** (éligible OR avec mention dédiée, sans pénaliser les assistants de mixage ni l'usage légitime de samples), **Co-Composition Assistée par IA** (outils harmoniques/MIDI plafonnés ARGENT/BRONZE si retravaillés humainement), et **IA Autonome Rejetée** (veto incluant détection rétroactive dans l'historique `Backup/`, pistes MIDI auxiliaires et imports synthétiques).

### Prérequis Matériels, Logiciels & Temps de Calcul (FR)

- **Logiciels minimum requis** : Ableton Live **10, 11 ou 12** (Windows/macOS) ; export Master sans perte (`.wav`, `.flac`, `.aiff`) ; navigateur 64 bits moderne (`Chrome/Edge/Brave >= 100`, `Firefox >= 105`, `Safari >= 16.4`) pour le Mode Avion WebAssembly, ou `veridaw-cli` 64 bits au-delà de `800 Mo`, `256` sauvegardes ou en `96 kHz`.
- **Matériel minimum & recommandé** :
  - Vérification seule (morceau/certificat) : **4 Go RAM** (`< 1–3 s`).
  - Studio Navigateur (WebAssembly) : **8 Go RAM / 4 cœurs** minimum (`<= 500 Mo`), **16 Go RAM** recommandé (`<= 800 Mo` / `~12–15` pistes gelées ; `wasm32` étant limité par l'adressage linéaire 32 bits).
  - `veridaw-cli` natif 64 bits : **16–32 Go RAM** recommandés pour les gros projets (`> 800 Mo` / `24+` pistes).
- **Temps de calcul mesurés** (référence `Ryzen 9 9950X3D`, `32 Go RAM`, WAV stéréo 48 kHz 16 bits) :
  - Léger (`164,8 Mo`, 4 pistes gelées, 3 min, 5 backups) : CLI **`8,6 s`** (`1,46 Go` RAM pic) · Chrome WASM **`19,7 s`** (`preflight` `0,03–0,51 s`).
  - Studio (`571,3 Mo`, 12 pistes gelées, 4 min, 15 backups) : CLI **`29,8 s`** (`2,65 Go` RAM pic) · Chrome WASM `~55–75 s`.
  - Lourd (`1 098,7 Mo`, 24 pistes gelées, 4 min, 30 backups) : CLI **`60,1 s`** (`3,70 Go` RAM pic — utiliser `veridaw-cli` 64 bits).
- **Garantie de reproductibilité scientifique** : relancer l'audit plusieurs fois sur le même projet et le même master produit toujours le même condensat reproductible (`reproducible_core_blake3`) entre exécutions, machines et entre `veridaw-cli` et `wasm-verifier` navigateur.
- **Modèle de menace & limites transparentes** : consultez [`THREAT_MODEL.md`](THREAT_MODEL.md) (garanties Ed25519 / `SLH-DSA` anti-downgrade, contre-audit `als_project_tree_blake3` et frontières hors ligne).
- **Test rapide sans risque (séquence sans importance / Kit Démo)** : aucun besoin d'exposer un morceau inédit — testez d'abord en Mode Avion sur une esquisse de 30 secondes ou téléchargez `web-static/data/veridaw_demo_sandbox_kit.zip` (~6,6 Mo, 3 pistes gelées + 5 sauvegardes + master) pour vérifier la reproductibilité à l'identique.
- **Licences** : Code logiciel soumis exclusivement à la **GNU AGPL-3.0-only** assortie des clauses de l'Article 7 (voir [`LICENSE`](LICENSE)). Le registre salé des greffons (`data/plugins_registry.*`) est exclu de l'AGPLv3 et protégé par le droit d'auteur et le droit *sui generis* des bases de données (Articles L112-3 et L341-1 à L343-7 du CPI — voir [`DATABASE_LICENSE.txt`](DATABASE_LICENSE.txt)).
- **Avis sur les marques** : VeriDAW est un projet open-source indépendant, non affilié, parrainé ni approuvé par Ableton AG. « Ableton » et « Ableton Live » sont des marques déposées d'Ableton AG, mentionnées uniquement à titre de compatibilité.

*Basé sur le protocole d'audit forensique VeriDAW (https://veridaw.org).*
