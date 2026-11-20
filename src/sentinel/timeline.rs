//! Ingestão e replay offline de eventos de timeline (Sysmon / Windows Event Log, S3, ADR-020).
//! Processa entradas exportadas sob orçamento estrito, redige linhas de comando (`SEC-02`),
//! detecta lacunas na sequência de `EventRecordID` e mantém bookmark para retomada (`AR-04`).

use crate::domain::sentinel::{
    EventEnvelope, EventQuality, ProcessKey, SENTINEL_SCHEMA_VERSION, SysmonEventKind,
    TimelineBookmark, redact_command_line,
};
use crate::sentinel::process::now_unix_ms;

/// Orçamento máximo de bytes para um arquivo de replay de eventos (16 MiB).
pub const MAX_REPLAY_BYTES: usize = 16 * 1024 * 1024;

/// Orçamento máximo de eventos processados por lote de replay.
pub const MAX_REPLAY_EVENTS: usize = 5_000;

/// Resultado de um ciclo de ingestão ou replay de eventos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineBatch {
    pub events: Vec<EventEnvelope>,
    pub dropped_or_missing_records: u64,
    pub bookmark: Option<TimelineBookmark>,
    pub gaps: Vec<String>,
}

/// Lê no máximo um byte além do orçamento para distinguir EOF de truncamento.
pub fn read_export(path: &std::path::Path) -> Result<String, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take(MAX_REPLAY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_REPLAY_BYTES {
        return Err("exportação excede 16 MiB".into());
    }
    String::from_utf8(bytes).map_err(|_| "esperado XML Sysmon em UTF-8".into())
}

pub fn classify_sysmon_code(code: u16) -> SysmonEventKind {
    match code {
        1 => SysmonEventKind::ProcessCreate,
        3 => SysmonEventKind::NetworkConnect,
        5 => SysmonEventKind::ProcessTerminate,
        7 => SysmonEventKind::ImageLoad,
        11 => SysmonEventKind::FileCreate,
        12..=14 => SysmonEventKind::RegistryEvent,
        22 => SysmonEventKind::DnsQuery,
        _ => SysmonEventKind::Other,
    }
}

#[derive(serde::Deserialize)]
struct ExportEvent {
    #[serde(rename = "System")]
    system: ExportSystem,
    #[serde(rename = "EventData", default)]
    data: ExportData,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ExportSystem {
    #[serde(rename = "EventRecordID")]
    record_id: u64,
    #[serde(rename = "EventID")]
    event_id: u16,
    channel: Option<String>,
    computer: Option<String>,
    time_created: Option<ExportTime>,
    provider: Option<ExportProvider>,
}

#[derive(serde::Deserialize)]
struct ExportTime {
    #[serde(rename = "@SystemTime")]
    value: String,
}

#[derive(serde::Deserialize)]
struct ExportProvider {
    #[serde(rename = "@Name")]
    name: String,
}

#[derive(Default, serde::Deserialize)]
struct ExportData {
    #[serde(rename = "Data", default)]
    fields: Vec<ExportField>,
}

#[derive(serde::Deserialize)]
struct ExportField {
    #[serde(rename = "@Name")]
    name: String,
    #[serde(rename = "$text", default)]
    value: String,
}

impl ExportData {
    fn value(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|field| field.name == name)
            .map(|field| field.value.trim())
    }
}

/// Faz o replay offline de eventos Sysmon em formato XML do Windows Event Log, aplicando bookmark,
/// detecção de lacunas de `EventRecordID` e redação de argumentos sensíveis (`SEC-02`, `AR-04`).
pub fn replay_sysmon_xml(
    xml_stream: &str,
    host_id: &str,
    boot_id: u64,
    resume_from: Option<&TimelineBookmark>,
) -> Result<TimelineBatch, String> {
    if xml_stream.len() > MAX_REPLAY_BYTES {
        return Err(format!(
            "lote de eventos excede o orçamento de {} bytes",
            MAX_REPLAY_BYTES
        ));
    }

    let ingested_at_unix_ms = now_unix_ms();
    let mut events = Vec::new();
    let mut gaps = Vec::new();
    let mut dropped_or_missing_records = 0u64;
    let mut last_record_id = resume_from.map(|b| b.last_record_id);
    let mut channel_name = resume_from
        .map(|b| b.channel.clone())
        .unwrap_or_else(|| "Microsoft-Windows-Sysmon/Operational".to_string());

    let mut reader = quick_xml::Reader::from_str(xml_stream);
    let mut total_blocks = 0;
    let mut origin = None;
    loop {
        use quick_xml::events::Event;
        let start = reader.buffer_position() as usize;
        let parsed = match reader.read_event() {
            Ok(Event::Start(tag)) if tag.local_name().as_ref() == "Event" => {
                total_blocks += 1;
                if total_blocks > MAX_REPLAY_EVENTS {
                    return Err(format!("mais de {MAX_REPLAY_EVENTS} eventos na exportação"));
                }
                if reader.read_to_end(tag.name()).is_err() {
                    gaps.push("bloco Event truncado".into());
                    break;
                }
                quick_xml::de::from_str::<ExportEvent>(
                    &xml_stream[start..reader.buffer_position() as usize],
                )
            }
            Ok(Event::DocType(_)) => return Err("DTD não permitido em exportações".into()),
            Ok(Event::Eof) => break,
            Ok(_) => continue,
            Err(_) => {
                gaps.push("XML inválido ou truncado".into());
                break;
            }
        };
        let Ok(event) = parsed else {
            gaps.push("evento com estrutura inválida".into());
            continue;
        };
        let record_id = event.system.record_id;
        let host_id = event
            .system
            .computer
            .as_deref()
            .filter(|c| !c.is_empty())
            .unwrap_or(host_id);
        if event
            .system
            .provider
            .as_ref()
            .is_some_and(|p| !p.name.eq_ignore_ascii_case("Microsoft-Windows-Sysmon"))
        {
            gaps.push(format!(
                "registro {record_id}: provedor fora do escopo Sysmon"
            ));
            continue;
        }
        let channel = event
            .system
            .channel
            .as_deref()
            .unwrap_or("Microsoft-Windows-Sysmon/Operational");
        if origin
            .as_ref()
            .is_some_and(|(h, c)| h != host_id || c != channel)
            || resume_from.is_some_and(|bm| bm.channel != channel)
        {
            return Err("a exportação e o cursor devem pertencer à mesma origem e canal".into());
        }
        if origin.is_none() && event.system.computer.as_deref().is_none_or(str::is_empty) {
            gaps.push("exportação sem Computer; origem limitada ao arquivo".into());
        }
        origin.get_or_insert_with(|| (host_id.to_owned(), channel.to_owned()));
        channel_name = channel.to_owned();
        // Retomada por bookmark: ignora registros já processados (idempotência no replay).
        if let Some(prev_id) = resume_from.map(|b| b.last_record_id)
            && record_id <= prev_id
        {
            continue;
        }

        if last_record_id.is_some_and(|prev| record_id <= prev) {
            return Err("EventRecordID duplicado ou fora de ordem na exportação".into());
        }
        let mut quality = EventQuality::Complete;
        if let Some(prev) = last_record_id
            && record_id.saturating_sub(prev) > 1
        {
            let missing = record_id - (prev + 1);
            dropped_or_missing_records += missing;
            quality = EventQuality::GapDetected;
            gaps.push(format!(
                "lacuna detectada no canal: {missing} registros ausentes entre EventRecordID {prev} e {record_id}"
            ));
        }
        last_record_id = Some(record_id);

        let event_code = event.system.event_id;
        let provider = event
            .system
            .provider
            .map(|p| p.name)
            .unwrap_or_else(|| "desconhecido".into());

        let observed_at_unix_ms = event
            .data
            .value("UtcTimeMs")
            .and_then(|s| s.parse::<u64>().ok())
            .or_else(|| {
                event
                    .system
                    .time_created
                    .as_ref()
                    .map(|t| t.value.as_str())
                    .and_then(|s| {
                        time::OffsetDateTime::parse(
                            s,
                            &time::format_description::well_known::Rfc3339,
                        )
                        .ok()
                    })
                    .and_then(|t| u64::try_from(t.unix_timestamp_nanos() / 1_000_000).ok())
            })
            .unwrap_or(0);
        if observed_at_unix_ms == 0 {
            quality = EventQuality::Partial;
            gaps.push(format!(
                "registro {record_id}: horário de origem desconhecido"
            ));
        }

        let pid = event
            .data
            .value("ProcessId")
            .and_then(|s| s.parse::<u32>().ok());
        let process_guid = event.data.value("ProcessGuid").map(str::to_string);
        let process_created_ms = event
            .data
            .value("ProcessCreatedUtcMs")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(if event_code == 1 {
                observed_at_unix_ms
            } else {
                0
            });

        let process_key = pid
            .filter(|_| process_guid.is_some() || process_created_ms != 0)
            .map(|pid_val| ProcessKey {
                host_id: host_id.to_string(),
                boot_id,
                pid: pid_val,
                created_at_unix_ms: process_created_ms,
                process_guid,
            });

        let parent_pid = event
            .data
            .value("ParentProcessId")
            .and_then(|s| s.parse::<u32>().ok());
        let parent_guid = event.data.value("ParentProcessGuid").map(str::to_string);
        let parent_created_ms = event
            .data
            .value("ParentProcessCreatedUtcMs")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let parent_process_key = parent_pid
            .filter(|_| parent_guid.is_some() || parent_created_ms != 0)
            .map(|ppid| ProcessKey {
                host_id: host_id.to_string(),
                boot_id,
                pid: ppid,
                created_at_unix_ms: parent_created_ms,
                process_guid: parent_guid,
            });

        let image_path = event.data.value("Image").map(str::to_string);
        let command_line_redacted = event.data.value("CommandLine").map(redact_command_line);
        let target_path = event
            .data
            .value("TargetFilename")
            .or_else(|| event.data.value("ImageLoaded"))
            .or_else(|| event.data.value("TargetObject"))
            .map(str::to_string);
        let remote_addr = event.data.value("DestinationIp").map(str::to_string);
        let remote_port = event
            .data
            .value("DestinationPort")
            .and_then(|s| s.parse::<u16>().ok());
        let dns_query = event.data.value("QueryName").map(str::to_string);
        let dns_answers = event
            .data
            .value("QueryResults")
            .map(|r| {
                r.split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        events.push(EventEnvelope {
            schema_version: SENTINEL_SCHEMA_VERSION.to_string(),
            event_id: format!(
                "evt-{}:{host_id}-{boot_id}-{}:{channel_name}-{record_id}",
                host_id.len(),
                channel_name.len()
            ),
            source: format!("sysmon_xml_replay:{host_id}"),
            provider,
            channel: channel_name.clone(),
            record_id,
            event_code,
            event_kind: classify_sysmon_code(event_code),
            observed_at_unix_ms,
            ingested_at_unix_ms,
            process_key,
            parent_process_key,
            image_path,
            command_line_redacted,
            target_path,
            remote_addr,
            remote_port,
            dns_query,
            dns_answers,
            quality,
            raw_ref: format!("{channel_name}#{record_id}"),
        });
    }

    let bookmark = last_record_id.map(|last| TimelineBookmark {
        channel: channel_name,
        last_record_id: last,
        updated_at_unix_ms: ingested_at_unix_ms,
    });

    Ok(TimelineBatch {
        events,
        dropped_or_missing_records,
        bookmark,
        gaps,
    })
}
