use std::io::Cursor;

use c2pa::assertions::{Actions, DigitalSourceType};
use c2pa::{Error as C2paError, Reader};
use serde::{Deserialize, Serialize};

use crate::decoder::AudioContainerHint;
use crate::error::DspExtractorError;

const GENERATIVE_SOURCE_MARKERS: [&str; 4] = [
    "trainedalgorithmicmedia",
    "compositewithtrainedalgorithmicmedia",
    "compositesynthetic",
    "trainedalgorithmicdata",
];

/// Summary of an offline embedded `C2PA` manifest probe on a `WAV` or `FLAC` audio stream.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct C2paProbeReport {
    /// True if a `C2PA` manifest store was embedded in the audio container.
    pub has_c2pa_manifest: bool,
    /// True if active claim actions or ingredients declare generative AI (`trainedAlgorithmicMedia`,
    /// `compositeWithTrainedAlgorithmicMedia`, `compositeSynthetic`, or `trainedAlgorithmicData`).
    pub generative_ai_detected: bool,
    /// Claim generator identifiers found in the active manifest, if present.
    pub claim_generators: Vec<String>,
    /// Normalized `digitalSourceType` values discovered across active actions.
    pub digital_source_types: Vec<String>,
}

/// Inspects an audio stream strictly offline for an embedded `C2PA` manifest and generative AI provenance tags.
///
/// Performs zero network calls: remote manifest fetching is disabled at compile time in `Cargo.toml`.
pub fn probe_c2pa_stream(
    bytes: &[u8],
    container_hint: AudioContainerHint,
) -> Result<C2paProbeReport, DspExtractorError> {
    let Some(mime) = resolve_c2pa_mime(bytes, container_hint) else {
        return Ok(C2paProbeReport::default());
    };

    let reader = match Reader::default().with_stream(mime, Cursor::new(bytes)) {
        Ok(reader) => reader,
        Err(
            C2paError::JumbfNotFound | C2paError::ProvenanceMissing | C2paError::UnsupportedType,
        ) => {
            return Ok(C2paProbeReport::default());
        }
        Err(err) => return Err(DspExtractorError::C2paProbeFailed(err.to_string())),
    };

    let mut report = C2paProbeReport {
        has_c2pa_manifest: true,
        generative_ai_detected: false,
        claim_generators: Vec::new(),
        digital_source_types: Vec::new(),
    };

    if let Some(manifest) = reader.active_manifest() {
        if let Some(info) = &manifest.claim_generator_info {
            for entry in info {
                if !entry.name.trim().is_empty() {
                    report.claim_generators.push(entry.name.clone());
                }
            }
        } else if let Some(generator) = manifest.claim_generator()
            && !generator.trim().is_empty()
        {
            report.claim_generators.push(generator.to_owned());
        }

        for label in [Actions::LABEL, "c2pa.actions.v2"] {
            if let Ok(actions) = manifest.find_assertion::<Actions>(label) {
                inspect_actions(&actions, &mut report);
            }
        }
    }

    // Fallback scan across the full JSON tree catches nested ingredient assertions.
    let store_json = reader.json();
    let lower_json = store_json.to_ascii_lowercase();
    if GENERATIVE_SOURCE_MARKERS
        .iter()
        .any(|marker| lower_json.contains(marker))
    {
        report.generative_ai_detected = true;
    }

    Ok(report)
}

fn resolve_c2pa_mime(bytes: &[u8], hint: AudioContainerHint) -> Option<&'static str> {
    match hint {
        AudioContainerHint::Wav => Some("audio/wav"),
        AudioContainerHint::Flac => Some("audio/flac"),
        AudioContainerHint::Aiff => None,
        AudioContainerHint::Auto => {
            if bytes.starts_with(b"RIFF") || bytes.starts_with(b"RF64") {
                Some("audio/wav")
            } else if bytes.starts_with(b"fLaC") {
                Some("audio/flac")
            } else {
                None
            }
        }
    }
}

fn inspect_actions(actions: &Actions, report: &mut C2paProbeReport) {
    for action in actions.actions() {
        if let Some(source_type) = action.source_type() {
            let rendered = source_type.to_string();
            report.digital_source_types.push(rendered);
            if is_generative_source_type(source_type) {
                report.generative_ai_detected = true;
            }
        }
    }
}

fn is_generative_source_type(source_type: &DigitalSourceType) -> bool {
    match source_type {
        DigitalSourceType::TrainedAlgorithmicMedia
        | DigitalSourceType::CompositeWithTrainedAlgorithmicMedia
        | DigitalSourceType::CompositeSynthetic
        | DigitalSourceType::TrainedAlgorithmicData => true,
        DigitalSourceType::Other(raw) => {
            let lower = raw.to_ascii_lowercase();
            GENERATIVE_SOURCE_MARKERS
                .iter()
                .any(|marker| lower.contains(marker))
        }
        _ => false,
    }
}
