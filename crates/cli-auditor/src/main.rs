#![forbid(unsafe_code)]

//! Command-line entrypoint (`veridaw-cli`) for air-gapped musician audits and `C2PA` JUMBF sealing.

use std::path::PathBuf;
use std::process::ExitCode;

use c2pa::SigningAlg;
use clap::{Parser, Subcommand, ValueEnum};
use cli_auditor::atomic_io::{read_file_bytes, write_file_atomic};
use cli_auditor::c2pa_seal::{inspect_sealed_audio, seal_master_with_c2pa};
use cli_auditor::error::AuditorError;
use cli_auditor::pipeline::{
    AuditProjectRequest, audit_ableton_project, preflight_ableton_project_with_inputs,
};
use cli_auditor::registry_loader::{pinned_authority_pubkey, verify_revocation_index};
use cli_auditor::run_smoke_test;
use dsp_extractor::AudioContainerHint;
use forensic_types::{Ed25519PublicKeyHex, SignedCertificateRecord, StaticRevocationIndex};
use time::OffsetDateTime;

#[derive(Debug, Parser)]
#[command(
    name = "veridaw-cli",
    version,
    about = "VeriDAW offline zero-knowledge DAW project auditor and C2PA JUMBF sealer"
)]
struct Cli {
    /// Execute fast deterministic post-build health verification (`--smoke-test`) and exit.
    #[arg(long)]
    smoke_test: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSigningAlg {
    Ed25519,
    Es256,
    Es384,
    Es512,
    Ps256,
}

impl From<CliSigningAlg> for SigningAlg {
    fn from(value: CliSigningAlg) -> Self {
        match value {
            CliSigningAlg::Ed25519 => Self::Ed25519,
            CliSigningAlg::Es256 => Self::Es256,
            CliSigningAlg::Es384 => Self::Es384,
            CliSigningAlg::Es512 => Self::Es512,
            CliSigningAlg::Ps256 => Self::Ps256,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Runs a fast read-only readiness diagnostic on an Ableton project before audit.
    Preflight {
        #[arg(long)]
        project_dir: PathBuf,
        #[arg(long)]
        als: Option<PathBuf>,
        #[arg(long)]
        master: Option<PathBuf>,
        #[arg(long)]
        stems_dir: Option<PathBuf>,
        #[arg(long)]
        tap_file: Option<PathBuf>,
    },
    /// Extracts a strictly offline zero-knowledge `ForensicDigest` (~15 KiB JSON) from an Ableton project.
    Audit {
        #[arg(long)]
        project_dir: PathBuf,
        #[arg(long)]
        als: Option<PathBuf>,
        #[arg(long)]
        master: PathBuf,
        #[arg(long)]
        registry: PathBuf,
        #[arg(long)]
        out_digest: PathBuf,
        #[arg(long)]
        authority_pubkey: Option<String>,
        #[arg(long, default_value_t = false)]
        resolve_external_samples: bool,
        #[arg(long)]
        stems_dir: Option<PathBuf>,
        #[arg(long)]
        tap_file: Option<PathBuf>,
    },
    /// Seals a verified `SignedCertificateRecord` into a lossless Master WAV/FLAC via C2PA JUMBF (`org.veridaw.audit`).
    Seal {
        #[arg(long)]
        master: PathBuf,
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        c2pa_cert_pem: PathBuf,
        #[arg(long)]
        c2pa_key_pem: PathBuf,
        #[arg(long, value_enum, default_value_t = CliSigningAlg::Ed25519)]
        alg: CliSigningAlg,
        #[arg(long)]
        out_audio: PathBuf,
        #[arg(long)]
        authority_pubkey: Option<String>,
    },
    /// Verifies a C2PA-sealed Master export offline against decoded PCM, Ed25519, and optional revocation index.
    Verify {
        #[arg(long)]
        audio: PathBuf,
        #[arg(long)]
        revocation_index: Option<PathBuf>,
        #[arg(long)]
        authority_pubkey: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.smoke_test {
        return match run_smoke_test() {
            Ok(()) => {
                println!("veridaw-cli smoke-test OK");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("smoke-test failed: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let Some(command) = cli.command else {
        eprintln!("error: specify a subcommand (audit, seal, verify) or --smoke-test");
        return ExitCode::FAILURE;
    };

    match run_command(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn parse_optional_pubkey(raw: Option<String>) -> Result<Option<Ed25519PublicKeyHex>, AuditorError> {
    match raw {
        Some(hex) => Ok(Some(Ed25519PublicKeyHex::parse(hex.trim())?)),
        None => Ok(Some(pinned_authority_pubkey()?)),
    }
}

#[allow(clippy::too_many_lines)]
fn run_command(command: Command) -> Result<(), AuditorError> {
    match command {
        Command::Preflight {
            project_dir,
            als,
            master,
            stems_dir,
            tap_file,
        } => {
            let report = preflight_ableton_project_with_inputs(
                &project_dir,
                als.as_deref(),
                master.as_deref(),
                stems_dir.as_deref(),
                tap_file.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Command::Audit {
            project_dir,
            als,
            master,
            registry,
            out_digest,
            authority_pubkey,
            resolve_external_samples,
            stems_dir,
            tap_file,
        } => {
            let expected_authority_pubkey = parse_optional_pubkey(authority_pubkey)?;
            let req = AuditProjectRequest {
                project_dir,
                als_file: als,
                master_audio: master,
                registry_path: registry,
                expected_authority_pubkey,
                audit_timestamp_utc: OffsetDateTime::now_utc().unix_timestamp(),
                resolve_external_samples,
                stems_dir,
                tap_file,
            };
            let output = audit_ableton_project(&req)?;
            write_file_atomic(&out_digest, &output.canonical_json_bytes)?;
            println!(
                "Exported zero-knowledge ForensicDigest ({} bytes, R_global={:.4}, pcm_blake3={}).",
                output.canonical_json_bytes.len(),
                output.digest.r_global_correlation,
                output.digest.pcm_audio_blake3.as_str()
            );
            Ok(())
        }
        Command::Seal {
            master,
            cert,
            c2pa_cert_pem,
            c2pa_key_pem,
            alg,
            out_audio,
            authority_pubkey,
        } => {
            let expected_authority_pubkey = parse_optional_pubkey(authority_pubkey)?;
            let master_bytes = read_file_bytes(&master)?;
            let cert_parsed: SignedCertificateRecord =
                serde_json::from_slice(&read_file_bytes(&cert)?)?;
            let cert_pem = read_file_bytes(&c2pa_cert_pem)?;
            let key_pem = read_file_bytes(&c2pa_key_pem)?;

            let sealed = seal_master_with_c2pa(
                &master_bytes,
                AudioContainerHint::Auto,
                &cert_parsed,
                &cert_pem,
                &key_pem,
                alg.into(),
                expected_authority_pubkey.as_ref(),
            )?;
            write_file_atomic(&out_audio, &sealed)?;
            println!(
                "Sealed C2PA master asset '{}' ({} bytes, cert_id={}).",
                out_audio.display(),
                sealed.len(),
                cert_parsed.payload.certificate_id
            );
            Ok(())
        }
        Command::Verify {
            audio,
            revocation_index,
            authority_pubkey,
        } => {
            let expected_authority_pubkey = parse_optional_pubkey(authority_pubkey)?;
            let audio_bytes = read_file_bytes(&audio)?;
            let index = match revocation_index {
                Some(idx_path) => {
                    let parsed: StaticRevocationIndex =
                        serde_json::from_slice(&read_file_bytes(&idx_path)?)?;
                    verify_revocation_index(&parsed, expected_authority_pubkey.as_ref())?;
                    Some(parsed)
                }
                None => None,
            };

            let report = inspect_sealed_audio(
                &audio_bytes,
                AudioContainerHint::Auto,
                expected_authority_pubkey.as_ref(),
                index.as_ref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
    }
}
