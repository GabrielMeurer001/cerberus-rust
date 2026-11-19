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

/// Extrai o conteúdo entre `<tag ...>` e `</tag>` sem alocação recursiva.
fn extract_tag_value<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let start_tag = xml.find(&open_prefix)?;
    let after_open = &xml[start_tag + open_prefix.len()..];
    let gt = after_open.find('>')?;
    let content_start = start_tag + open_prefix.len() + gt + 1;
    let remaining = &xml[content_start..];
    let end_rel = remaining.find(&close_tag)?;
    Some(remaining[..end_rel].trim())
}

/// Extrai um atributo `Attr='valor'` ou `Attr="valor"` dentro de uma tag `<tag ...>`.
fn extract_tag_attr<'a>(xml: &'a str, tag: &str, attr: &str) -> Option<&'a str> {
    let open_prefix = format!("<{tag}");
    let start = xml.find(&open_prefix)?;
    let after = &xml[start + open_prefix.len()..];
    let end_tag = after.find('>')?;
    let header = &after[..end_tag];
    for quote in ['"', '\''] {
        let pattern = format!("{attr}={quote}");
        if let Some(pos) = header.find(&pattern) {
            let val_start = pos + pattern.len();
            let rest = &header[val_start..];
            if let Some(end_q) = rest.find(quote) {
                return Some(&rest[..end_q]);
            }
        }
    }
    None
}

/// Extrai campos `<Data Name="Campo">Valor</Data>` do EventData do Sysmon.
fn extract_event_data<'a>(xml: &'a str, field_name: &str) -> Option<&'a str> {
    for quote in ['"', '\''] {
        let pattern = format!("<Data Name={quote}{field_name}{quote}>");
        if let Some(pos) = xml.find(&pattern) {
            let start = pos + pattern.len();
            let rest = &xml[start..];
            if let Some(end) = rest.find("</Data>") {
                return Some(rest[..end].trim());
            }
        }
    }
    None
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

    let mut cursor = xml_stream;
    let mut total_blocks = 0usize;

    while let Some(start) = cursor.find("<Event") {
        let after_start = &cursor[start..];
        let Some(end_rel) = after_start.find("</Event>") else {
            gaps.push("bloco <Event> truncado sem tag de fechamento </Event>".into());
            break;
        };
        let block = &after_start[..end_rel + "</Event>".len()];
        cursor = &after_start[end_rel + "</Event>".len()..];

        total_blocks += 1;
        if total_blocks > MAX_REPLAY_EVENTS {
            gaps.push(format!(
                "limite de {MAX_REPLAY_EVENTS} eventos por lote atingido; restante omitido"
            ));
            break;
        }

        let Some(record_id_str) = extract_tag_value(block, "EventRecordID") else {
            gaps.push("evento ignorado: EventRecordID ausente".into());
            continue;
        };
        let Ok(record_id) = record_id_str.parse::<u64>() else {
            gaps.push(format!(
                "evento ignorado: EventRecordID inválido ({record_id_str})"
            ));
            continue;
        };

        // Retomada por bookmark: ignora registros já processados (idempotência no replay).
        if let Some(prev_id) = resume_from.map(|b| b.last_record_id)
            && record_id <= prev_id
        {
            continue;
        }

        let mut quality = EventQuality::Complete;
        if let Some(prev) = last_record_id
            && record_id > prev + 1
        {
            let missing = record_id - (prev + 1);
            dropped_or_missing_records += missing;
            quality = EventQuality::GapDetected;
            gaps.push(format!(
                "lacuna detectada no canal: {missing} registros ausentes entre EventRecordID {prev} e {record_id}"
            ));
        }
        last_record_id = Some(record_id);

        let event_code = extract_tag_value(block, "EventID")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let provider = extract_tag_attr(block, "Provider", "Name")
            .unwrap_or("Microsoft-Windows-Sysmon")
            .to_string();
        if let Some(ch) = extract_tag_value(block, "Channel")
            && !ch.is_empty()
        {
            channel_name = ch.to_string();
        }

        let observed_at_unix_ms = extract_event_data(block, "UtcTimeMs")
            .and_then(|s| s.parse::<u64>().ok())
            .or_else(|| {
                extract_tag_attr(block, "TimeCreated", "SystemTime")
                    .and_then(|s| s.parse::<u64>().ok())
            })
            .unwrap_or(ingested_at_unix_ms);

        let pid = extract_event_data(block, "ProcessId").and_then(|s| s.parse::<u32>().ok());
        let process_guid = extract_event_data(block, "ProcessGuid").map(str::to_string);
        let process_created_ms = extract_event_data(block, "ProcessCreatedUtcMs")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(observed_at_unix_ms);

        let process_key = pid.map(|pid_val| ProcessKey {
            host_id: host_id.to_string(),
            boot_id,
            pid: pid_val,
            created_at_unix_ms: process_created_ms,
            process_guid,
        });

        let parent_pid =
            extract_event_data(block, "ParentProcessId").and_then(|s| s.parse::<u32>().ok());
        let parent_guid = extract_event_data(block, "ParentProcessGuid").map(str::to_string);
        let parent_created_ms = extract_event_data(block, "ParentProcessCreatedUtcMs")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let parent_process_key = parent_pid.map(|ppid| ProcessKey {
            host_id: host_id.to_string(),
            boot_id,
            pid: ppid,
            created_at_unix_ms: parent_created_ms,
            process_guid: parent_guid,
        });

        let image_path = extract_event_data(block, "Image").map(str::to_string);
        let command_line_redacted =
            extract_event_data(block, "CommandLine").map(redact_command_line);
        let target_path = extract_event_data(block, "TargetFilename")
            .or_else(|| extract_event_data(block, "ImageLoaded"))
            .or_else(|| extract_event_data(block, "TargetObject"))
            .map(str::to_string);
        let remote_addr = extract_event_data(block, "DestinationIp").map(str::to_string);
        let remote_port =
            extract_event_data(block, "DestinationPort").and_then(|s| s.parse::<u16>().ok());
        let dns_query = extract_event_data(block, "QueryName").map(str::to_string);
        let dns_answers = extract_event_data(block, "QueryResults")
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
            event_id: format!("evt-{record_id}-{event_code}"),
            source: "sysmon_xml_replay".into(),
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
