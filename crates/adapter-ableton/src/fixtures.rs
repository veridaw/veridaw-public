//! Synthetic in-memory Ableton Live 10/11/12 `.als` fixture generator and adversarial tests.

use crate::backup_diff::BackupFileInput;
use crate::error::AbletonError;
use crate::gzip_guard::MAX_ALS_DECOMPRESSED_BYTES;
use crate::{InMemoryProjectSource, parse_als_bytes, parse_project, parse_project_with_limit};
use flate2::Compression;
use flate2::write::GzEncoder;
use forensic_types::{PluginFormat, SampleCategory, TopologyAnomalyKind, TrackKind};
use std::fmt::Write as _;
use std::io::Write;

fn gzip_compress(xml: &str) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(xml.as_bytes()).expect("gzip write");
    enc.finish().expect("gzip finish")
}

fn live10_synthetic_xml() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="10.1_370" SchemaChangeCount="4" Creator="Ableton Live 10.1">
  <LiveSet>
    <NextPointeeId Value="200"/>
    <Tracks>
      <MidiTrack Id="1">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Master"/></AudioOutputRouting>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="0.85"/></Volume>
          </Mixer>
          <MainSequencer>
            <ClipTimeable><ArrangerAutomation><Events>
              <MidiClip Id="10" Time="0">
                <CurrentStart Value="0"/><CurrentEnd Value="16"/>
                <Loop><LoopStart Value="0"/><LoopEnd Value="4"/></Loop>
                <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
                  <MidiNoteEvent Time="0.0" Duration="0.5" Velocity="96" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
                  <MidiNoteEvent Time="1.0" Duration="0.5" Velocity="84" OffVelocity="60" VelocityDeviation="0" IsEnabled="true"/>
                </Notes></KeyTrack></KeyTracks></Notes>
              </MidiClip>
            </Events></ArrangerAutomation></ClipTimeable>
          </MainSequencer>
          <DeviceChain><Devices>
            <Operator><On><Manual Value="true"/></On><Pointee Id="20"/></Operator>
            <OriginalSimpler><On><Manual Value="true"/></On><Pointee Id="21"/></OriginalSimpler>
            <PluginDevice>
              <On><Manual Value="true"/></On>
              <PluginDesc><VstPluginInfo>
                <UniqueId Value="1399157357"/>
                <Buffer>dead beef 01 02 03 04</Buffer>
              </VstPluginInfo></PluginDesc>
            </PluginDevice>
            <PluginDevice>
              <On><Manual Value="true"/></On>
              <PluginDesc><AuPluginInfo>
                <Manufacturer Value="1634758764"/>
                <ComponentType Value="1635085685"/>
                <ComponentSubType Value="1937337972"/>
              </AuPluginInfo></PluginDesc>
            </PluginDevice>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
    </Tracks>
    <MasterTrack>
      <DeviceChain>
        <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
        <Mixer>
          <Speaker><Manual Value="true"/></Speaker>
          <Volume><Manual Value="1.0"/></Volume>
          <Tempo><Manual Value="126.0"/><AutomationTarget Id="30"/></Tempo>
        </Mixer>
      </DeviceChain>
    </MasterTrack>
  </LiveSet>
</Ableton>"#.to_owned()
}

fn live11_take_lanes_and_samples_xml() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="11.3_11300" SchemaChangeCount="5" Creator="Ableton Live 11.3">
  <LiveSet>
    <NextPointeeId Value="300"/>
    <Tracks>
      <MidiTrack Id="1">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Master"/></AudioOutputRouting>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="0.9"/></Volume>
          </Mixer>
          <MainSequencer>
            <ClipTimeable><ArrangerAutomation><Events>
              <MidiClip Id="11" Time="4">
                <Name Value="Lead &amp; Arp"/>
                <CurrentStart Value="4"/><CurrentEnd Value="12"/>
                <Loop><LoopStart Value="0"/><LoopEnd Value="4"/></Loop>
                <Notes><KeyTracks><KeyTrack><MidiKey Value="64"/><Notes>
                  <MidiNoteEvent Time="0.02" Duration="0.5" Velocity="91" OffVelocity="52" VelocityDeviation="6.5" IsEnabled="true"/>
                  <MidiNoteEvent Time="1.24" Duration="0.5" Velocity="105" OffVelocity="70" VelocityDeviation="-3.5" IsEnabled="true"/>
                  <MidiNoteEvent Time="2.0" Duration="0.25" Velocity="80" OffVelocity="64" VelocityDeviation="0" IsEnabled="false"/>
                  <MidiNoteEvent Time="6.0" Duration="0.5" Velocity="72" OffVelocity="60" VelocityDeviation="0" IsEnabled="true"/>
                </Notes></KeyTrack></KeyTracks>
                <PerNoteEventList><PerNoteEvent Id="1"/><PerNoteEvent Id="2"/></PerNoteEventList>
                </Notes>
              </MidiClip>
            </Events></ArrangerAutomation></ClipTimeable>
          </MainSequencer>
          <DeviceChain><Devices>
            <InstrumentVector><On><Manual Value="true"/></On><Pointee Id="41"/></InstrumentVector>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <AudioTrack Id="2">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Master"/></AudioOutputRouting>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="0.8"/></Volume>
          </Mixer>
          <MainSequencer>
            <TakeLanes><TakeLanes>
              <TakeLane Id="0"><ClipSlotList/></TakeLane>
              <TakeLane Id="1"><ClipSlotList/></TakeLane>
            </TakeLanes></TakeLanes>
            <ClipTimeable><ArrangerAutomation><Events>
              <AudioClip Id="50" Time="0">
                <CurrentStart Value="0"/><CurrentEnd Value="16"/>
                <SampleRef><FileRef>
                  <RelativePath Value="Samples/Recorded/take_01.wav"/>
                  <OriginalFileSize Value="882044"/><OriginalCrc Value="123456"/>
                </FileRef><LastModDate Value="1700000000"/><DefaultDuration Value="441000"/><DefaultSampleRate Value="44100"/></SampleRef>
                <WarpMarkers><WarpMarker BeatTime="0" SecTime="0"/><WarpMarker BeatTime="16" SecTime="8.0"/></WarpMarkers>
              </AudioClip>
              <AudioClip Id="51" Time="16">
                <CurrentStart Value="16"/><CurrentEnd Value="24"/>
                <SampleRef><FileRef>
                  <RelativePath><RelativePathElement Dir="Samples"/><RelativePathElement Dir="Processed"/><RelativePathElement Dir="Freeze"/></RelativePath>
                  <Name Value="pad_freeze.wav"/>
                </FileRef><DefaultDuration Value="384000"/><DefaultSampleRate Value="48000"/></SampleRef>
              </AudioClip>
              <AudioClip Id="52" Time="24">
                <CurrentStart Value="24"/><CurrentEnd Value="32"/>
                <SampleRef><FileRef>
                  <RelativePath Value="Samples/Imported/hat_loop.wav"/>
                </FileRef><DefaultDuration Value="192000"/><DefaultSampleRate Value="48000"/></SampleRef>
              </AudioClip>
            </Events></ArrangerAutomation></ClipTimeable>
          </MainSequencer>
        </DeviceChain>
      </AudioTrack>
    </Tracks>
    <MasterTrack>
      <DeviceChain>
        <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
        <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume><Tempo><Manual Value="120.0"/></Tempo></Mixer>
      </DeviceChain>
    </MasterTrack>
  </LiveSet>
</Ableton>"#.to_owned()
}

fn live12_main_and_vst3_xml(note_count: usize, include_extra_track: bool) -> String {
    let mut notes_xml = String::new();
    for i in 0..note_count {
        let vel = 70 + (i % 45);
        let _ = write!(
            notes_xml,
            r#"<MidiNoteEvent Time="{i}.0" Duration="0.5" Velocity="{vel}" OffVelocity="60" VelocityDeviation="2.0" IsEnabled="true"/>"#
        );
    }
    let extra = if include_extra_track {
        r#"<AudioTrack Id="9"><TrackGroupId Value="-1"/><DeviceChain><AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="0.7"/></Volume></Mixer></DeviceChain></AudioTrack>"#
    } else {
        ""
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="9" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="500"/>
    <Tracks>
      <MidiTrack Id="1">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="0.75"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <MidiClip Id="10" Time="0">
              <CurrentStart Value="0"/><CurrentEnd Value="16"/>
              <Loop><LoopStart Value="0"/><LoopEnd Value="16"/></Loop>
              <Notes><KeyTracks><KeyTrack><MidiKey Value="48"/><Notes>{notes_xml}</Notes></KeyTrack></KeyTracks></Notes>
            </MidiClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <DeviceChain><Devices>
            <Drift><On><Manual Value="true"/></On><Pointee Id="11"/></Drift>
            <AudioEffectGroupDevice>
              <On><Manual Value="true"/></On>
              <Branches><AudioEffectBranch><DeviceChain><Devices>
                <Roar><On><Manual Value="true"/></On><Pointee Id="12"/></Roar>
                <PluginDevice><On><Manual Value="true"/></On>
                  <PluginDesc><Vst3PluginInfo>
                    <Uid><Fields.0 Value="-1660416000"/><Fields.1 Value="1212213459"/><Fields.2 Value="-2147483648"/><Fields.3 Value="305419896"/></Uid>
                    <Preset><Vst3Preset><Buffer>01020304AABBCCDD</Buffer></Vst3Preset></Preset>
                  </Vst3PluginInfo></PluginDesc>
                </PluginDevice>
                <MxDeviceAudioEffect>
                  <On><Manual Value="true"/></On>
                  <SourceContext><BranchSourceContext><FileRef><RelativePath Value="Devices/custom_fx.amxd"/></FileRef></BranchSourceContext></SourceContext>
                </MxDeviceAudioEffect>
              </Devices></DeviceChain></AudioEffectBranch></Branches>
            </AudioEffectGroupDevice>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      {extra}
    </Tracks>
    <MainTrack>
      <DeviceChain>
        <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
        <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume><Tempo><Manual Value="122.0"/><AutomationTarget Id="77"/></Tempo></Mixer>
      </DeviceChain>
      <AutomationEnvelopes><Envelopes>
        <AutomationEnvelope Id="1">
          <EnvelopeTarget><PointeeId Value="77"/></EnvelopeTarget>
          <Automation><Events><FloatEvent Time="0" Value="122.0"/><FloatEvent Time="32" Value="132.0"/></Events></Automation>
        </AutomationEnvelope>
      </Envelopes></AutomationEnvelopes>
    </MainTrack>
  </LiveSet>
</Ableton>"#
    )
}

#[test]
fn parses_live10_master_track_vst2_au_and_native() {
    let als = gzip_compress(&live10_synthetic_xml());
    let session = parse_als_bytes(&als, 1_795_000_000).expect("parse Live 10");
    assert_eq!(session.host_metadata.major_version, 10);
    assert_eq!(session.host_metadata.minor_version, 1);
    assert!(session.topology.is_valid);
    assert!(
        session
            .active_tracks
            .iter()
            .any(|t| t.kind == TrackKind::MasterOrMain)
    );

    let uids: Vec<&str> = session
        .active_plugins
        .iter()
        .map(|p| p.canonical_uid.as_str())
        .collect();
    assert!(uids.contains(&"ableton-native:Operator"));
    assert!(uids.contains(&"ableton-native:OriginalSimpler"));
    assert!(uids.contains(&"vst2:5365726d"));
    assert!(uids.contains(&"au:6170706c:61756d75:73796e74"));

    let vst2 = session
        .active_plugins
        .iter()
        .find(|p| p.format == PluginFormat::Vst2)
        .expect("vst2 present");
    assert!(vst2.state_buffer_blake3.is_some());
}

#[test]
fn parses_live11_take_lanes_samples_and_midi_biometrics() {
    let als = gzip_compress(&live11_take_lanes_and_samples_xml());
    let session = parse_als_bytes(&als, 1_795_100_000).expect("parse Live 11");
    assert_eq!(session.host_metadata.major_version, 11);
    assert_eq!(session.midi_biometrics.total_enabled_notes, 2);
    assert_eq!(session.midi_biometrics.disabled_notes_count, 1);
    assert_eq!(session.midi_biometrics.out_of_loop_residual_notes_count, 1);
    assert_eq!(session.midi_biometrics.mpe_expression_events_count, 2);
    assert!(session.midi_biometrics.velocity_deviation_nonzero_ratio > 0.99);
    assert!(session.midi_biometrics.micro_timing_std_beats > 0.0);

    assert_eq!(session.sample_provenances.len(), 3);
    assert_eq!(
        session.sample_provenances[0].category,
        SampleCategory::Recorded
    );
    assert!(session.sample_provenances[0].has_take_lanes);
    assert_eq!(
        session.sample_provenances[0].original_file_size,
        Some(882_044)
    );
    assert_eq!(session.sample_provenances[0].original_crc, Some(123_456));
    assert!((session.sample_provenances[0].duration_seconds - 10.0).abs() < 1e-6);
    assert_eq!(session.sample_provenances[0].warp_markers.len(), 2);
    assert_eq!(
        session.sample_provenances[1].category,
        SampleCategory::ProcessedFreeze
    );
    assert_eq!(
        session.sample_provenances[2].category,
        SampleCategory::Imported
    );
}

#[test]
fn parses_live12_main_track_vst3_m4l_tempo_and_non_monotonic_backups() {
    let main_als = gzip_compress(&live12_main_and_vst3_xml(8, false));
    let mut source = InMemoryProjectSource::new();
    source
        .insert(
            "Devices/custom_fx.amxd",
            b"ampf\x04\x00\x00\x00mxpat{}".to_vec(),
        )
        .expect("insert amxd");

    let backups = vec![
        BackupFileInput {
            relative_path: "Backup/Proj [2026-11-24 100000].als".to_owned(),
            bytes: gzip_compress(&live12_main_and_vst3_xml(4, false)),
            fallback_mtime_utc: None,
        },
        BackupFileInput {
            relative_path: "Backup/Proj [2026-11-24 110000].als".to_owned(),
            bytes: gzip_compress(&live12_main_and_vst3_xml(12, true)),
            fallback_mtime_utc: None,
        },
        BackupFileInput {
            relative_path: "Backup/Proj [2026-11-24 120000].als".to_owned(),
            bytes: gzip_compress(&live12_main_and_vst3_xml(10, true)),
            fallback_mtime_utc: None,
        },
    ];

    let session = parse_project(&main_als, 1_795_560_000, &backups, &source).expect("Live 12");
    assert_eq!(session.host_metadata.major_version, 12);
    assert_eq!(session.backup_chronology.len(), 4);
    assert!(session.backup_chronology[2].is_non_monotonic_step);
    assert!(session.backup_chronology[3].is_non_monotonic_step);
    assert!(session.backup_chronology[3].midi_note_events_delta < 0);

    assert!((session.tempo_automation.initial_bpm - 122.0).abs() < 1e-6);
    assert_eq!(session.tempo_automation.points.len(), 2);
    assert!((session.tempo_automation.points[1].bpm - 132.0).abs() < 1e-6);

    let uids: Vec<&str> = session
        .active_plugins
        .iter()
        .map(|p| p.canonical_uid.as_str())
        .collect();
    assert!(uids.contains(&"ableton-native:Drift"));
    assert!(uids.contains(&"ableton-native:Roar"));
    assert!(uids.contains(&"vst3:9d081000-4840e8d3-80000000-12345678"));
    assert!(uids.iter().any(|u| u.starts_with("m4l-amxd:")));
}

const ANTI_DECOY_SYNTHETIC_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="12" MinorVersion="0" SchemaChangeCount="1" Creator="Ableton Live 12.0">
  <LiveSet>
    <NextPointeeId Value="100"/>
    <Tracks>
      <GroupTrack Id="10">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
        </DeviceChain>
      </GroupTrack>
      <GroupTrack Id="11">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="false"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
        </DeviceChain>
      </GroupTrack>
      <MidiTrack Id="1">
        <TrackGroupId Value="10"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/GroupTrack"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="0.8"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <MidiClip Id="1" Time="0"><CurrentStart Value="0"/><CurrentEnd Value="8"/>
              <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
                <MidiNoteEvent Time="0" Duration="1" Velocity="100" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
              </Notes></KeyTrack></KeyTracks></Notes>
            </MidiClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <DeviceChain><Devices>
            <Operator><On><Manual Value="true"/></On></Operator>
            <Drift><On><Manual Value="false"/></On></Drift>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MidiTrack Id="2">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="false"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <MidiClip Id="2" Time="0"><CurrentStart Value="0"/><CurrentEnd Value="8"/>
              <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
                <MidiNoteEvent Time="0" Duration="1" Velocity="100" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
              </Notes></KeyTrack></KeyTracks></Notes>
            </MidiClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <DeviceChain><Devices><Meld><On><Manual Value="true"/></On></Meld></Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MidiTrack Id="3">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="0.0"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <MidiClip Id="3" Time="0"><CurrentStart Value="0"/><CurrentEnd Value="8"/>
              <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
                <MidiNoteEvent Time="0" Duration="1" Velocity="100" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
              </Notes></KeyTrack></KeyTracks></Notes>
            </MidiClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <DeviceChain><Devices><Roar><On><Manual Value="true"/></On></Roar></Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MidiTrack Id="4">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <DeviceChain><Devices><Tension><On><Manual Value="true"/></On></Tension></Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MidiTrack Id="5">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/None"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <MidiClip Id="5" Time="0"><CurrentStart Value="0"/><CurrentEnd Value="8"/>
              <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
                <MidiNoteEvent Time="0" Duration="1" Velocity="100" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
              </Notes></KeyTrack></KeyTracks></Notes>
            </MidiClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <DeviceChain><Devices><Collision><On><Manual Value="true"/></On></Collision></Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MidiTrack Id="6">
        <TrackGroupId Value="11"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/GroupTrack"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <MidiClip Id="6" Time="0"><CurrentStart Value="0"/><CurrentEnd Value="8"/>
              <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
                <MidiNoteEvent Time="0" Duration="1" Velocity="100" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
              </Notes></KeyTrack></KeyTracks></Notes>
            </MidiClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <DeviceChain><Devices><UltraAnalog><On><Manual Value="true"/></On></UltraAnalog></Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
    </Tracks>
    <MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer></DeviceChain></MainTrack>
  </LiveSet>
</Ableton>"#;

#[test]
fn anti_decoy_filter_rejects_muted_silent_clipless_unrouted_bypassed_and_dead_group_plugins() {
    let als = gzip_compress(ANTI_DECOY_SYNTHETIC_XML);
    let session = parse_als_bytes(&als, 1_795_200_000).expect("anti-decoy parse");
    assert_eq!(session.active_plugins.len(), 1);
    assert_eq!(
        session.active_plugins[0].canonical_uid,
        "ableton-native:Operator"
    );
}

#[test]
fn topology_audit_detects_scripted_xml_grafting() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="12" MinorVersion="0" SchemaChangeCount="1" Creator="Ableton Live 12.0">
  <LiveSet>
    <NextPointeeId Value="100"/>
    <Tracks>
      <MidiTrack Id="1">
        <DeviceChain><Devices>
          <Operator><Pointee Id="1"/><Pointee Id="1"/><Pointee Id="5"/><Pointee Id="120"/><Pointee Id="200500"/></Operator>
        </Devices></DeviceChain>
        <AutomationTarget Id="150"/>
        <ModulationTarget Id="160"/>
      </MidiTrack>
    </Tracks>
  </LiveSet>
</Ableton>"#;

    let als = gzip_compress(xml);
    let session = parse_als_bytes(&als, 1_795_300_000).expect("topology parse");
    assert!(!session.topology.is_valid);
    assert_eq!(session.topology.duplicate_pointee_ids_count, 1);
    assert!(session.topology.out_of_bounds_pointee_ids_count >= 4);
    assert!(
        session
            .topology
            .anomalies
            .iter()
            .any(|a| a.kind == TopologyAnomalyKind::DuplicatePointeeId)
    );
    assert!(
        session
            .topology
            .anomalies
            .iter()
            .any(|a| a.kind == TopologyAnomalyKind::PointeeIdExceedsNextPointeeId)
    );
    assert!(
        session
            .topology
            .anomalies
            .iter()
            .any(|a| a.kind == TopologyAnomalyKind::AutomationTargetOutOfBounds)
    );
    assert!(
        session
            .topology
            .anomalies
            .iter()
            .any(|a| a.kind == TopologyAnomalyKind::ModulationTargetOutOfBounds)
    );
    assert!(
        session
            .topology
            .anomalies
            .iter()
            .any(|a| a.kind == TopologyAnomalyKind::AbnormalIdDiscontinuity)
    );
}

#[test]
fn security_rejects_xxe_doctype_and_custom_entities() {
    let xxe_doctype = r#"<?xml version="1.0"?>
<!DOCTYPE Ableton [ <!ENTITY secret SYSTEM "file:///etc/passwd"> ]>
<Ableton MajorVersion="12" MinorVersion="0" SchemaChangeCount="1" Creator="Ableton Live 12.0"><LiveSet/></Ableton>"#;
    let err1 = parse_als_bytes(&gzip_compress(xxe_doctype), 0).unwrap_err();
    assert!(matches!(err1, AbletonError::ForbiddenXmlEntity));

    let xxe_ref = r#"<?xml version="1.0"?>
<Ableton MajorVersion="12" MinorVersion="0" SchemaChangeCount="1" Creator="Ableton Live 12.0">
  <LiveSet><Note>&secret;</Note></LiveSet>
</Ableton>"#;
    let err2 = parse_als_bytes(&gzip_compress(xxe_ref), 0).unwrap_err();
    assert!(matches!(err2, AbletonError::ForbiddenXmlEntity));
}

#[test]
fn security_aborts_gzip_decompression_bomb_over_512_mib() {
    // Construct a real 513 MiB zero payload streamed directly into GzEncoder (~520 KiB compressed).
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    let header = b"<?xml version=\"1.0\"?><Ableton MajorVersion=\"12\" MinorVersion=\"0\" Creator=\"Ableton Live 12.0\"><LiveSet><!-- ";
    enc.write_all(header).expect("write header");
    let zeros = vec![b' '; 1024 * 1024];
    for _ in 0..513 {
        enc.write_all(&zeros).expect("write zero mib");
    }
    let bomb_bytes = enc.finish().expect("finish bomb");

    let err = parse_als_bytes(&bomb_bytes, 0).unwrap_err();
    assert!(matches!(
        err,
        AbletonError::DecompressionLimitExceeded {
            limit_bytes: MAX_ALS_DECOMPRESSED_BYTES
        }
    ));

    // Also verify tight custom cap.
    let small = gzip_compress(&live10_synthetic_xml());
    let src = InMemoryProjectSource::new();
    let err_small = parse_project_with_limit(&small, 0, &[], &src, 64).unwrap_err();
    assert!(matches!(
        err_small,
        AbletonError::DecompressionLimitExceeded { limit_bytes: 64 }
    ));
}

#[test]
fn security_rejects_path_traversal_and_unsupported_host_version() {
    let traversal_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="12" MinorVersion="0" SchemaChangeCount="1" Creator="Ableton Live 12.0">
  <LiveSet><NextPointeeId Value="20"/><Tracks>
    <MidiTrack Id="1">
      <DeviceChain>
        <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
        <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
        <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
          <MidiClip Id="1" Time="0"><CurrentStart Value="0"/><CurrentEnd Value="4"/>
            <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
              <MidiNoteEvent Time="0" Duration="1" Velocity="100" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
            </Notes></KeyTrack></KeyTracks></Notes>
          </MidiClip>
        </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
        <DeviceChain><Devices>
          <MxDeviceAudioEffect><On><Manual Value="true"/></On>
            <SourceContext><BranchSourceContext><FileRef><RelativePath Value="../../etc/passwd"/></FileRef></BranchSourceContext></SourceContext>
          </MxDeviceAudioEffect>
        </Devices></DeviceChain>
      </DeviceChain>
    </MidiTrack>
  </Tracks><MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer></DeviceChain></MainTrack></LiveSet>
</Ableton>"#;
    let err_path = parse_als_bytes(&gzip_compress(traversal_xml), 0).unwrap_err();
    assert!(matches!(err_path, AbletonError::PathTraversalAttempt(_)));

    let old_live_xml = r#"<?xml version="1.0"?><Ableton MajorVersion="5" MinorVersion="9.7_1" Creator="Ableton Live 9.7"><LiveSet/></Ableton>"#;
    let err_ver = parse_als_bytes(&gzip_compress(old_live_xml), 0).unwrap_err();
    assert!(matches!(
        err_ver,
        AbletonError::UnsupportedHostVersion { .. }
    ));
}

#[test]
fn backup_phylogeny_detects_disjoint_pointee_ids_and_midi_lag1_autocorr() {
    let main_als = gzip_compress(&live12_main_and_vst3_xml(8, true));
    let source = InMemoryProjectSource::new();

    let authentic_backups = vec![
        BackupFileInput {
            relative_path: "Backup/Proj [2026-11-24 100000].als".to_owned(),
            bytes: gzip_compress(&live12_main_and_vst3_xml(4, false)),
            fallback_mtime_utc: None,
        },
        BackupFileInput {
            relative_path: "Backup/Proj [2026-11-24 110000].als".to_owned(),
            bytes: gzip_compress(&live12_main_and_vst3_xml(10, true)),
            fallback_mtime_utc: None,
        },
    ];
    let auth_session =
        parse_project(&main_als, 1_795_560_000, &authentic_backups, &source).expect("auth");
    assert_eq!(
        auth_session.backup_chronology[0].pointee_id_continuity_ratio,
        None
    );
    for snap in &auth_session.backup_chronology[1..] {
        assert!(
            snap.pointee_id_continuity_ratio.is_some_and(|r| r >= 0.5),
            "expected authentic continuity >= 0.5, got {:?}",
            snap.pointee_id_continuity_ratio
        );
    }

    // Scripted disjoint backup using completely unrelated PointeeId values.
    let disjoint_backup_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="1" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="9999"/>
    <Tracks>
      <MidiTrack Id="1"><DeviceChain><Devices>
        <Drift><On><Manual Value="true"/></On><Pointee Id="9101"/></Drift>
        <Roar><On><Manual Value="true"/></On><Pointee Id="9102"/></Roar>
      </Devices></DeviceChain></MidiTrack>
    </Tracks>
    <MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume><Tempo><Manual Value="122.0"/></Tempo></Mixer></DeviceChain></MainTrack>
  </LiveSet>
</Ableton>"#;
    let fake_backups = vec![BackupFileInput {
        relative_path: "Backup/Proj [2026-11-24 100000].als".to_owned(),
        bytes: gzip_compress(disjoint_backup_xml),
        fallback_mtime_utc: None,
    }];
    let fake_session =
        parse_project(&main_als, 1_795_560_000, &fake_backups, &source).expect("disjoint");
    assert_eq!(
        fake_session.backup_chronology[1].pointee_id_continuity_ratio,
        Some(0.0)
    );

    // Correlated human-like micro-timing drift vs rigid quantized notes.
    let mut corr_notes = String::new();
    for i in 0..16_i32 {
        let drift = 0.025 * (f64::from(i) * 0.45).sin();
        let t = f64::from(i) + drift;
        let _ = write!(
            corr_notes,
            r#"<MidiNoteEvent Time="{t:.6}" Duration="0.25" Velocity="90" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>"#
        );
    }
    let corr_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="12" MinorVersion="0" SchemaChangeCount="1" Creator="Ableton Live 12.0">
  <LiveSet><NextPointeeId Value="50"/><Tracks>
    <MidiTrack Id="1"><DeviceChain>
      <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
      <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
      <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
        <MidiClip Id="1" Time="0"><CurrentStart Value="0"/><CurrentEnd Value="16"/>
          <Loop><LoopStart Value="0"/><LoopEnd Value="16"/></Loop>
          <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>{corr_notes}</Notes></KeyTrack></KeyTracks></Notes>
        </MidiClip>
      </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
    </DeviceChain></MidiTrack>
  </Tracks><MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer></DeviceChain></MainTrack></LiveSet>
</Ableton>"#
    );
    let corr_session = parse_als_bytes(&gzip_compress(&corr_xml), 0).expect("corr midi");
    assert!(
        corr_session.midi_biometrics.micro_timing_lag1_autocorr > 0.5,
        "expected positive lag-1 groove autocorr > 0.5, got {}",
        corr_session.midi_biometrics.micro_timing_lag1_autocorr
    );

    let rigid_session = parse_als_bytes(&gzip_compress(&live12_main_and_vst3_xml(12, false)), 0)
        .expect("rigid midi");
    assert!(
        rigid_session
            .midi_biometrics
            .micro_timing_lag1_autocorr
            .abs()
            < 1e-6,
        "expected ~0 autocorr on quantized grid"
    );
}

#[test]
fn handles_unconsolidated_external_audio_and_empty_rel_paths_safely() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="1" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="40"/>
    <Tracks>
      <AudioTrack Id="1">
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer><Sample><ArrangerAutomation><Events>
            <AudioClip Id="1" Time="0">
              <CurrentStart Value="0"/><CurrentEnd Value="16"/>
              <SampleRef><FileRef><RelativePath Value="../../../ExternalLibrary/chord_loop.wav"/></FileRef></SampleRef>
            </AudioClip>
            <AudioClip Id="2" Time="16">
              <CurrentStart Value="16"/><CurrentEnd Value="24"/>
              <SampleRef><FileRef><RelativePath Value=""/></FileRef></SampleRef>
            </AudioClip>
          </Events></ArrangerAutomation></Sample></MainSequencer>
          <DeviceChain><Devices>
            <MxDeviceAudioEffect><On><Manual Value="true"/></On>
              <SourceContext><BranchSourceContext><FileRef><RelativePath Value="../../../UserLibrary/custom_device.amxd"/></FileRef></BranchSourceContext></SourceContext>
            </MxDeviceAudioEffect>
          </Devices></DeviceChain>
        </DeviceChain>
      </AudioTrack>
    </Tracks>
    <MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume><Tempo><Manual Value="126.0"/></Tempo></Mixer></DeviceChain></MainTrack>
  </LiveSet>
</Ableton>"#;

    let als_bytes = gzip_compress(xml);
    let source = InMemoryProjectSource::new();
    let local = crate::parse_project_local(&als_bytes, 1_795_600_000, &[], &source)
        .expect("parse ext refs");
    assert_eq!(local.local_sample_assets.len(), 0);
    assert_eq!(local.session.sample_provenances.len(), 2);
    assert_eq!(
        local.session.sample_provenances[0].category,
        SampleCategory::Imported
    );
    assert_eq!(
        local.session.sample_provenances[1].category,
        SampleCategory::Other
    );
    assert!(
        local
            .session
            .active_plugins
            .iter()
            .any(|p| p.canonical_uid.starts_with("m4l-amxd-ext:"))
    );

    let clip_traversal_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="1" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="10"/>
    <Tracks>
      <AudioTrack Id="1">
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer><Sample><ArrangerAutomation><Events>
            <AudioClip Id="1" Time="0">
              <CurrentStart Value="0"/><CurrentEnd Value="8"/>
              <SampleRef><FileRef><RelativePath Value="../../etc/passwd"/></FileRef></SampleRef>
            </AudioClip>
          </Events></ArrangerAutomation></Sample></MainSequencer>
        </DeviceChain>
      </AudioTrack>
    </Tracks>
    <MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer></DeviceChain></MainTrack>
  </LiveSet>
</Ableton>"#;

    let err_clip = parse_als_bytes(&gzip_compress(clip_traversal_xml), 0).unwrap_err();
    assert!(matches!(err_clip, AbletonError::PathTraversalAttempt(_)));
}

#[test]
fn unrolls_looped_midi_clips_without_inflating_biometrics_and_ignores_session_slots() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="1" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="50"/>
    <Tracks>
      <MidiTrack Id="1">
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume></Mixer>
          <MainSequencer>
            <ClipSlotList>
              <ClipSlot Id="0"><ClipSlot><Value>
                <MidiClip Id="99" Time="0">
                  <CurrentStart Value="0"/><CurrentEnd Value="16"/>
                  <Loop><LoopStart Value="0"/><LoopEnd Value="4"/><LoopOn Value="true"/></Loop>
                  <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
                    <MidiNoteEvent Time="0" Duration="0.5" Velocity="100" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
                  </Notes></KeyTrack></KeyTracks></Notes>
                </MidiClip>
              </Value></ClipSlot></ClipSlot>
            </ClipSlotList>
            <ClipTimeable><ArrangerAutomation><Events>
              <MidiClip Id="1" Time="0">
                <CurrentStart Value="0"/><CurrentEnd Value="32"/>
                <Loop><LoopStart Value="0"/><LoopEnd Value="4"/><StartRelative Value="0"/><LoopOn Value="true"/></Loop>
                <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
                  <MidiNoteEvent Time="0.0" Duration="0.5" Velocity="96" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
                  <MidiNoteEvent Time="2.0" Duration="0.5" Velocity="84" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
                </Notes></KeyTrack></KeyTracks></Notes>
              </MidiClip>
            </Events></ArrangerAutomation></ClipTimeable>
          </MainSequencer>
          <DeviceChain><Devices><Operator><On><Manual Value="true"/></On></Operator></Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
    </Tracks>
    <MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/></Volume><Tempo><Manual Value="120.0"/></Tempo></Mixer></DeviceChain></MainTrack>
  </LiveSet>
</Ableton>"#;

    let session = parse_als_bytes(&gzip_compress(xml), 1_795_700_000).expect("parse looped midi");
    assert_eq!(
        session.midi_biometrics.total_enabled_notes, 2,
        "biometrics must count only authored notes, not unrolled loops or session slots"
    );
    assert_eq!(
        session.local_midi_activity.len(),
        16,
        "2 notes over a 4-beat loop spanning 32 beats must unroll into 16 local events"
    );
    assert!((session.local_midi_activity.last().expect("last").start_beat - 30.0).abs() < 1e-6);
}

fn live12_freeze_and_envelopes_xml() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="1" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="100"/>
    <Tracks>
      <MidiTrack Id="1">
        <Freeze Value="true"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="0.5"/><AutomationTarget Id="11"/></Volume>
          </Mixer>
          <MainSequencer>
            <ClipTimeable><ArrangerAutomation><Events>
              <MidiClip Id="2" Time="0">
                <CurrentStart Value="0"/><CurrentEnd Value="16"/>
                <Loop><LoopStart Value="0"/><LoopEnd Value="4"/><LoopOn Value="true"/></Loop>
                <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
                  <MidiNoteEvent Time="0.0" Duration="0.5" Velocity="100" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
                </Notes></KeyTrack></KeyTracks></Notes>
              </MidiClip>
            </Events></ArrangerAutomation></ClipTimeable>
          </MainSequencer>
          <FreezeSequencer>
            <Sample><ArrangerAutomation><Events>
              <AudioClip Id="3" Time="16">
                <CurrentStart Value="16"/><CurrentEnd Value="32"/>
                <IsWarped Value="true"/>
                <Loop><LoopStart Value="16"/><LoopEnd Value="32"/><LoopOn Value="false"/></Loop>
                <SampleRef><FileRef><RelativePath Value="Samples/Processed/Freeze/frozen_synth.wav"/></FileRef></SampleRef>
              </AudioClip>
            </Events></ArrangerAutomation></Sample>
          </FreezeSequencer>
          <DeviceChain><Devices><Operator><On><Manual Value="true"/></On></Operator></Devices></DeviceChain>
        </DeviceChain>
        <AutomationEnvelopes><Envelopes>
          <AutomationEnvelope Id="10">
            <EnvelopeTarget><PointeeId Value="11"/></EnvelopeTarget>
            <Automation><Events><FloatEvent Time="-63072000" Value="0.25"/><FloatEvent Time="16" Value="0.80"/></Events></Automation>
          </AutomationEnvelope>
        </Envelopes></AutomationEnvelopes>
      </MidiTrack>
      <AudioTrack Id="2">
        <Freeze Value="false"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="0.75"/></Volume>
          </Mixer>
          <MainSequencer>
            <TakeLanes><TakeLanes>
              <TakeLane Id="0"><ClipSlotList><ClipSlot Id="0"><ClipSlot><Value>
                <AudioClip Id="20" Time="0">
                  <CurrentStart Value="0"/><CurrentEnd Value="8"/>
                  <SampleRef><FileRef><RelativePath Value="Samples/Recorded/unused_take.wav"/></FileRef></SampleRef>
                </AudioClip>
              </Value></ClipSlot></ClipSlot></ClipSlotList></TakeLane>
            </TakeLanes></TakeLanes>
            <ClipTimeable><ArrangerAutomation><Events>
              <AudioClip Id="21" Time="0">
                <CurrentStart Value="0"/><CurrentEnd Value="8"/>
                <IsWarped Value="false"/>
                <Loop><LoopStart Value="4.5"/><LoopEnd Value="8.5"/><LoopOn Value="false"/></Loop>
                <SampleRef><FileRef><RelativePath Value="Samples/Imported/main_vocal.wav"/></FileRef></SampleRef>
              </AudioClip>
            </Events></ArrangerAutomation></ClipTimeable>
          </MainSequencer>
          <FreezeSequencer>
            <Sample><ArrangerAutomation><Events>
              <AudioClip Id="22" Time="0">
                <CurrentStart Value="0"/><CurrentEnd Value="8"/>
                <SampleRef><FileRef><RelativePath Value="Samples/Processed/Freeze/stale_residual.wav"/></FileRef></SampleRef>
              </AudioClip>
            </Events></ArrangerAutomation></Sample>
          </FreezeSequencer>
        </DeviceChain>
      </AudioTrack>
    </Tracks>
    <MainTrack>
      <DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="0.9"/><AutomationTarget Id="99"/></Volume><Tempo><Manual Value="120.0"/></Tempo></Mixer></DeviceChain>
      <AutomationEnvelopes><Envelopes>
        <AutomationEnvelope Id="90">
          <EnvelopeTarget><PointeeId Value="99"/></EnvelopeTarget>
          <Automation><Events><FloatEvent Time="0" Value="1.0"/><FloatEvent Time="32" Value="0.0"/></Events></Automation>
        </AutomationEnvelope>
      </Envelopes></AutomationEnvelopes>
    </MainTrack>
  </LiveSet>
</Ableton>"#
        .to_owned()
}

#[test]
fn freeze_sequencer_only_extracted_when_frozen_and_take_lanes_excluded_and_volume_envelopes_parsed()
{
    let xml = live12_freeze_and_envelopes_xml();
    let mut source = InMemoryProjectSource::new();
    source
        .insert("Samples/Processed/Freeze/frozen_synth.wav", vec![1, 2, 3])
        .expect("insert frozen");
    source
        .insert("Samples/Imported/main_vocal.wav", vec![4, 5, 6])
        .expect("insert vocal");

    let parsed = crate::parse_project_local(&gzip_compress(&xml), 1_795_800_000, &[], &source)
        .expect("parse frozen+take_lanes+envelopes");

    // Frozen MIDI track keeps MIDI biometrics but suppresses duplicate synthetic MIDI activity.
    assert_eq!(parsed.session.midi_biometrics.total_enabled_notes, 1);
    assert_eq!(parsed.session.local_midi_activity.len(), 0);

    // Residual stale FreezeSequencer clip on unfrozen AudioTrack + TakeLane clip are excluded.
    assert_eq!(parsed.local_sample_assets.len(), 2);
    let paths: Vec<&str> = parsed
        .local_sample_assets
        .iter()
        .map(|a| a.sanitized_rel_path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec![
            "Samples/Processed/Freeze/frozen_synth.wav",
            "Samples/Imported/main_vocal.wav"
        ]
    );
    assert!(parsed.local_sample_assets[0].is_warped);
    assert!(!parsed.local_sample_assets[1].is_warped);
    assert_eq!(
        parsed.local_sample_assets[0].track_volume_automation.len(),
        2
    );
    assert!((parsed.master_volume_linear - 0.9).abs() < 1e-9);
    assert_eq!(
        parsed.master_volume_automation,
        vec![(0.0, 1.0), (32.0, 0.0)]
    );
}

#[test]
fn sample_volume_scales_gains_and_midi_feeder_track_skips_synthetic_activity() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="1" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="200"/>
    <Tracks>
      <MidiTrack Id="12">
        <Freeze Value="false"/>
        <DeviceChain>
          <MidiInputRouting><Target Value="MidiIn/External.All/-1"/></MidiInputRouting>
          <MidiOutputRouting><Target Value="MidiOut/None"/></MidiOutputRouting>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="0.5"/></Volume>
          </Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <MidiClip Id="1" Time="0">
              <CurrentStart Value="0"/><CurrentEnd Value="8"/>
              <Loop><LoopStart Value="0"/><LoopEnd Value="8"/><LoopOn Value="false"/></Loop>
              <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
                <MidiNoteEvent Time="0.0" Duration="1.0" Velocity="100" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
                <MidiNoteEvent Time="2.0" Duration="1.0" Velocity="90" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
              </Notes></KeyTrack></KeyTracks></Notes>
            </MidiClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <DeviceChain><Devices><Operator><On><Manual Value="true"/></On></Operator></Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MidiTrack Id="28">
        <Freeze Value="true"/>
        <DeviceChain>
          <MidiInputRouting><Target Value="MidiIn/Track.12/DeviceOut.1.-1"/></MidiInputRouting>
          <MidiOutputRouting><Target Value="MidiOut/None"/></MidiOutputRouting>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="0.8"/></Volume>
          </Mixer>
          <DeviceChain><Devices><Drift><On><Manual Value="true"/></On></Drift></Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <AudioTrack Id="30">
        <Freeze Value="false"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="0.4"/><AutomationTarget Id="44"/></Volume>
          </Mixer>
          <MainSequencer><Sample><ArrangerAutomation><Events>
            <AudioClip Id="5" Time="0">
              <CurrentStart Value="0"/><CurrentEnd Value="8"/>
              <IsWarped Value="false"/>
              <SampleVolume Value="2.5"/>
              <Loop><LoopStart Value="0"/><LoopEnd Value="4"/><LoopOn Value="false"/></Loop>
              <SampleRef><FileRef><RelativePath Value="Samples/Imported/clip_gain.wav"/></FileRef></SampleRef>
            </AudioClip>
          </Events></ArrangerAutomation></Sample></MainSequencer>
        </DeviceChain>
        <AutomationEnvelopes><Envelopes>
          <AutomationEnvelope Id="43">
            <EnvelopeTarget><PointeeId Value="44"/></EnvelopeTarget>
            <Automation><Events><FloatEvent Time="0" Value="0.2"/><FloatEvent Time="8" Value="0.6"/></Events></Automation>
          </AutomationEnvelope>
        </Envelopes></AutomationEnvelopes>
      </AudioTrack>
    </Tracks>
    <MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/><Tempo><Manual Value="120.0"/></Tempo></Volume></Mixer></DeviceChain></MainTrack>
  </LiveSet>
</Ableton>"#;

    let mut source = InMemoryProjectSource::new();
    source
        .insert("Samples/Imported/clip_gain.wav", vec![10, 20, 30])
        .expect("insert clip");

    let parsed = crate::parse_project_local(&gzip_compress(xml), 1_795_900_000, &[], &source)
        .expect("parse sample volume and midi feeder");

    assert_eq!(parsed.session.midi_biometrics.total_enabled_notes, 2);
    assert_eq!(parsed.session.local_midi_activity.len(), 0);
    assert_eq!(parsed.local_sample_assets.len(), 1);
    let asset = &parsed.local_sample_assets[0];
    assert!((asset.track_volume_linear - 1.0).abs() < 1e-9);
    assert_eq!(asset.track_volume_automation.len(), 2);
    assert!((asset.track_volume_automation[0].1 - 0.5).abs() < 1e-9);
    assert!((asset.track_volume_automation[1].1 - 1.5).abs() < 1e-9);
}

#[test]
fn speaker_bool_event_automation_gates_track_gain_with_step_transitions() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="1" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="300"/>
    <Tracks>
      <MidiTrack Id="21">
        <Freeze Value="true"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer>
            <Speaker><Manual Value="false"/><AutomationTarget Id="500"/></Speaker>
            <Volume><Manual Value="0.25"/></Volume>
          </Mixer>
          <FreezeSequencer><ClipTimeable><ArrangerAutomation><Events>
            <AudioClip Id="7" Time="0">
              <CurrentStart Value="0"/><CurrentEnd Value="192"/>
              <Loop><LoopStart Value="0"/><LoopEnd Value="192"/><LoopOn Value="false"/></Loop>
              <SampleRef><FileRef><RelativePath Value="Samples/Processed/Freeze/drums.wav"/></FileRef></SampleRef>
            </AudioClip>
          </Events></ArrangerAutomation></ClipTimeable></FreezeSequencer>
        </DeviceChain>
        <AutomationEnvelopes><Envelopes>
          <AutomationEnvelope Id="10">
            <EnvelopeTarget><PointeeId Value="500"/></EnvelopeTarget>
            <Automation><Events>
              <BoolEvent Time="-63072000" Value="true"/>
              <BoolEvent Time="0" Value="true"/>
              <BoolEvent Time="0" Value="false"/>
              <BoolEvent Time="128" Value="true"/>
            </Events></Automation>
          </AutomationEnvelope>
        </Envelopes></AutomationEnvelopes>
      </MidiTrack>
    </Tracks>
    <MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/><Tempo><Manual Value="120.0"/></Tempo></Volume></Mixer></DeviceChain></MainTrack>
  </LiveSet>
</Ableton>"#;

    let mut source = InMemoryProjectSource::new();
    source
        .insert("Samples/Processed/Freeze/drums.wav", vec![1, 2, 3, 4])
        .expect("insert drums freeze");

    let parsed = crate::parse_project_local(&gzip_compress(xml), 1_796_000_000, &[], &source)
        .expect("parse speaker automation");

    assert_eq!(parsed.local_sample_assets.len(), 1);
    let auto = &parsed.local_sample_assets[0].track_volume_automation;
    assert_eq!(
        auto,
        &vec![
            (-63_072_000.0, 0.25),
            (0.0, 0.25),
            (0.0, 0.0),
            (128.0, 0.0),
            (128.0, 0.25),
        ]
    );
}

#[test]
fn internal_sequencer_unfrozen_track_flagged_in_local_diagnostics_without_leaking_name() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="1" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="400"/>
    <Tracks>
      <MidiTrack Id="30">
        <Name>
          <EffectiveName Value="22-Nepheton 2"/>
          <UserName Value="22-Nepheton 2 Custom"/>
        </Name>
        <Freeze Value="false"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer>
            <Speaker><Manual Value="true"/></Speaker>
            <Volume><Manual Value="0.8"/></Volume>
          </Mixer>
          <Devices>
            <PluginDevice Id="90">
              <On><Manual Value="true"/></On>
              <PluginDesc><Vst3PluginInfo><Fields.0 Value="1"/><Fields.1 Value="2"/><Fields.2 Value="3"/><Fields.3 Value="4"/></Vst3PluginInfo></PluginDesc>
            </PluginDevice>
          </Devices>
        </DeviceChain>
      </MidiTrack>
    </Tracks>
    <MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/><Tempo><Manual Value="120.0"/></Tempo></Volume></Mixer></DeviceChain></MainTrack>
  </LiveSet>
</Ableton>"#;

    let source = InMemoryProjectSource::new();
    let parsed = crate::parse_project_local(&gzip_compress(xml), 1_796_000_000, &[], &source)
        .expect("parse internal sequencer track");

    let midi_diag = parsed
        .local_track_diagnostics
        .iter()
        .find(|d| d.kind == TrackKind::Midi)
        .expect("midi track diagnostic");
    assert_eq!(midi_diag.track_name, "22-Nepheton 2 Custom");
    assert!(!midi_diag.is_frozen);
    assert!(midi_diag.routed_to_main_bus);
    assert_eq!(midi_diag.midi_clip_count, 0);
    assert!(midi_diag.has_external_plugin);

    let session_bytes =
        forensic_types::to_canonical_json_bytes(&parsed.session).expect("serialize session");
    let session_json = String::from_utf8_lossy(&session_bytes);
    assert!(!session_json.contains("Nepheton"));
    assert!(!session_json.contains("22-Nepheton"));
}

const ANTI_CHEAT_MAIN_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="5" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="500"/>
    <Tracks>
      <MidiTrack Id="1">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <MidiInputRouting><Target Value="MidiIn/Track.2"/></MidiInputRouting>
          <AudioOutputRouting><Target Value="AudioOut/Main"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="0.85"/></Volume></Mixer>
          <MainSequencer><ClipTimeable><ArrangerAutomation><Events>
            <MidiClip Id="10" Time="0"><CurrentStart Value="0"/><CurrentEnd Value="8"/>
              <Notes><KeyTracks><KeyTrack><MidiKey Value="60"/><Notes>
                <MidiNoteEvent Time="0.0" Duration="0.5" Velocity="90" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
                <MidiNoteEvent Time="0.5" Duration="0.5" Velocity="92" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
                <MidiNoteEvent Time="1.03" Duration="0.5" Velocity="88" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
                <MidiNoteEvent Time="1.5" Duration="0.5" Velocity="95" OffVelocity="64" VelocityDeviation="0" IsEnabled="true"/>
              </Notes></KeyTrack></KeyTracks></Notes>
            </MidiClip>
          </Events></ArrangerAutomation></ClipTimeable></MainSequencer>
          <DeviceChain><Devices>
            <Operator><On><Manual Value="true"/></On><Pointee Id="10"/></Operator>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MidiTrack Id="2">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/None"/></AudioOutputRouting>
          <MidiOutputRouting><Target Value="MidiOut/Track.1"/></MidiOutputRouting>
          <Mixer><Speaker><Manual Value="false"/></Speaker><Volume><Manual Value="0.0"/></Volume></Mixer>
          <DeviceChain><Devices>
            <PluginDevice>
              <On><Manual Value="true"/></On>
              <PluginDesc><VstPluginInfo><UniqueId Value="1399024690"/></VstPluginInfo></PluginDesc>
            </PluginDevice>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
      <MidiTrack Id="3">
        <TrackGroupId Value="-1"/>
        <DeviceChain>
          <AudioOutputRouting><Target Value="AudioOut/None"/></AudioOutputRouting>
          <Mixer><Speaker><Manual Value="false"/></Speaker><Volume><Manual Value="0.0"/></Volume></Mixer>
          <DeviceChain><Devices>
            <PluginDevice>
              <On><Manual Value="false"/></On>
              <PluginDesc><VstPluginInfo><UniqueId Value="1131702389"/></VstPluginInfo></PluginDesc>
            </PluginDevice>
          </Devices></DeviceChain>
        </DeviceChain>
      </MidiTrack>
    </Tracks>
    <MainTrack><DeviceChain><Mixer><Speaker><Manual Value="true"/></Speaker><Volume><Manual Value="1.0"/><Tempo><Manual Value="120.0"/></Tempo></Volume></Mixer></DeviceChain></MainTrack>
  </LiveSet>
</Ableton>"#;

const ANTI_CHEAT_BACKUP_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Ableton MajorVersion="5" MinorVersion="12.1_12100" SchemaChangeCount="2" Creator="Ableton Live 12.1">
  <LiveSet>
    <NextPointeeId Value="400"/>
    <Tracks>
      <MidiTrack Id="9">
        <DeviceChain><Devices>
          <PluginDevice>
            <On><Manual Value="true"/></On>
            <PluginDesc><VstPluginInfo><UniqueId Value="1095321422"/></VstPluginInfo></PluginDesc>
          </PluginDevice>
        </Devices></DeviceChain>
      </MidiTrack>
    </Tracks>
  </LiveSet>
</Ableton>"#;

#[test]
fn anti_cheat_captures_midi_feeder_aux_muted_and_backup_deleted_plugins_and_grid_ratio() {
    // Track 1: Active synth track pulling MIDI from Track 2 (MidiIn/Track.2).
    // Track 2: Muted/unrouted MIDI feeder hosting Scaler 2 (vst2:53636c32 -> 1399024690).
    // Track 3: Muted unrouted MIDI track hosting Cthulhu (vst2:43746875 -> 1131702389).
    // Backup snapshot: previously contained an autonomous AI plugin (vst2:4149474e -> 1095321422) deleted from main.
    let backups = vec![BackupFileInput {
        relative_path: "Backup/Proj [2026-12-13 100000].als".to_owned(),
        bytes: gzip_compress(ANTI_CHEAT_BACKUP_XML),
        fallback_mtime_utc: Some(1_796_800_000),
    }];
    let source = InMemoryProjectSource::new();
    let session = parse_project(
        &gzip_compress(ANTI_CHEAT_MAIN_XML),
        1_796_803_600,
        &backups,
        &source,
    )
    .expect("parse anti-cheat project");

    let active_uids: Vec<&str> = session
        .active_plugins
        .iter()
        .map(|p| p.canonical_uid.as_str())
        .collect();
    assert!(active_uids.contains(&"ableton-native:Operator"));
    assert!(
        active_uids.contains(&"vst2:53636c32"),
        "MIDI feeder plugin must be promoted into active_plugins: {active_uids:?}"
    );

    assert!(
        session
            .historical_and_aux_plugin_uids
            .contains(&"vst2:43746875".to_owned()),
        "muted/unrouted MIDI track plugin must be captured in historical_and_aux_plugin_uids: {:?}",
        session.historical_and_aux_plugin_uids
    );
    assert!(
        session
            .historical_and_aux_plugin_uids
            .contains(&"vst2:4149474e".to_owned()),
        "deleted backup plugin must be captured in historical_and_aux_plugin_uids: {:?}",
        session.historical_and_aux_plugin_uids
    );

    // 3 out of 4 notes (0.0, 0.5, 1.5) are snapped to the 1/16th grid; 1.03 is off-grid.
    assert!(
        (session.midi_biometrics.grid_snapped_note_ratio - 0.75).abs() < 1e-6,
        "expected grid_snapped_note_ratio == 0.75, got {}",
        session.midi_biometrics.grid_snapped_note_ratio
    );
}
