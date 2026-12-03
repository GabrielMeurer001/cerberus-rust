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

fn classify_event_kind(provider: &str, code: u16) -> SysmonEventKind {
    if provider.eq_ignore_ascii_case("Microsoft-Windows-Sysmon") {
        classify_sysmon_code(code)
    } else if provider.eq_ignore_ascii_case("Microsoft-Windows-Security-Auditing") && code == 4688 {
        SysmonEventKind::ProcessCreate
    } else {
        SysmonEventKind::Other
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
    event_id: ExportEventId,
    channel: Option<String>,
    computer: Option<String>,
    time_created: Option<ExportTime>,
    provider: Option<ExportProvider>,
}

#[derive(serde::Deserialize)]
struct ExportEventId {
    #[serde(rename = "$text")]
    value: u16,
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
    #[serde(rename = "@Name", default)]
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
    replay_xml_inner(xml_stream, host_id, boot_id, resume_from, true)
}

/// Normaliza eventos XML gerais do Windows Event Log (`.evtx` exportado ou canal consultado sob
/// demanda via `wevtapi.dll`), preservando provedores do sistema além do Sysmon.
pub fn replay_eventlog_xml(
    xml_stream: &str,
    host_id: &str,
    boot_id: u64,
    resume_from: Option<&TimelineBookmark>,
) -> Result<TimelineBatch, String> {
    replay_xml_inner(xml_stream, host_id, boot_id, resume_from, false)
}

fn parse_pid_str(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

#[allow(clippy::too_many_lines)]
fn replay_xml_inner(
    xml_stream: &str,
    host_id: &str,
    boot_id: u64,
    resume_from: Option<&TimelineBookmark>,
    sysmon_only: bool,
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
        if sysmon_only
            && event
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

        let event_code = event.system.event_id.value;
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
            .or_else(|| event.data.value("NewProcessId"))
            .and_then(parse_pid_str);
        let process_guid = event.data.value("ProcessGuid").map(str::to_string);
        let process_created_ms = event
            .data
            .value("ProcessCreatedUtcMs")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(
                if matches!(
                    classify_event_kind(&provider, event_code),
                    SysmonEventKind::ProcessCreate
                ) {
                    observed_at_unix_ms
                } else {
                    0
                },
            );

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
            .or_else(|| {
                event
                    .data
                    .value("ProcessId")
                    .filter(|_| event.data.value("NewProcessId").is_some())
            })
            .and_then(parse_pid_str);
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

        let image_path = event
            .data
            .value("Image")
            .or_else(|| event.data.value("NewProcessName"))
            .or_else(|| event.data.value("ImagePath"))
            .map(str::to_string);
        let command_line_redacted = event.data.value("CommandLine").map(redact_command_line);
        let target_path = event
            .data
            .value("TargetFilename")
            .or_else(|| event.data.value("ImageLoaded"))
            .or_else(|| event.data.value("TargetObject"))
            .or_else(|| event.data.value("ServiceName"))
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

        let event_kind = classify_event_kind(&provider, event_code);
        events.push(EventEnvelope {
            schema_version: SENTINEL_SCHEMA_VERSION.to_string(),
            event_id: format!(
                "evt-{}:{host_id}-{boot_id}-{}:{channel_name}-{record_id}",
                host_id.len(),
                channel_name.len()
            ),
            source: if sysmon_only {
                format!("sysmon_xml_replay:{host_id}")
            } else {
                format!("windows_eventlog:{host_id}")
            },
            provider,
            channel: channel_name.clone(),
            record_id,
            event_code,
            event_kind,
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

/// Número máximo de eventos lidos em uma consulta sob demanda de canal ao vivo do Event Log.
pub const MAX_LIVE_EVENTLOG_EVENTS: usize = 500;

/// Lê arquivo `.evtx` nativo via `wevtapi.dll` (`EvtQueryFilePath`) devolvendo XML `<Events>`.
#[cfg(windows)]
pub fn read_evtx_xml(path: &std::path::Path) -> Result<String, String> {
    let path_str = path.to_str().ok_or("caminho de arquivo .evtx inválido")?;
    evt_query_to_xml(path_str, true, MAX_REPLAY_EVENTS)
}

#[cfg(not(windows))]
pub fn read_evtx_xml(_path: &std::path::Path) -> Result<String, String> {
    Err("leitura nativa de .evtx disponível apenas no Windows".into())
}

/// Consulta sob demanda um canal do Windows Event Log (`System`, `Application`,
/// `Microsoft-Windows-Sysmon/Operational`, `Security`) via `wevtapi.dll`.
#[cfg(windows)]
pub fn query_live_channel_xml(channel: &str, max_events: usize) -> Result<String, String> {
    let limit = max_events.clamp(1, MAX_LIVE_EVENTLOG_EVENTS);
    evt_query_to_xml(channel, false, limit)
}

#[cfg(not(windows))]
pub fn query_live_channel_xml(_channel: &str, _max_events: usize) -> Result<String, String> {
    Err("consulta ao Windows Event Log disponível apenas no Windows".into())
}

#[cfg(windows)]
fn evt_query_to_xml(target: &str, is_file: bool, max_events: usize) -> Result<String, String> {
    use crate::sentinel::win_dyn::{load_dll, resolve, to_wide, utf16_nul_to_string};
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, GetLastError,
    };

    const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
    const EVT_QUERY_FILE_PATH: u32 = 0x2;
    const EVT_QUERY_FORWARD_DIRECTION: u32 = 0x100;
    const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
    const EVT_RENDER_EVENT_XML: u32 = 1;
    const ERROR_EVT_CHANNEL_NOT_FOUND: u32 = 15007;
    const MAX_EVENT_XML_BYTES: u32 = 64 * 1024;

    type EvtQueryFn =
        unsafe extern "system" fn(*mut c_void, *const u16, *const u16, u32) -> *mut c_void;
    type EvtNextFn =
        unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void, u32, u32, *mut u32) -> i32;
    type EvtRenderFn = unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        u32,
        u32,
        *mut c_void,
        *mut u32,
        *mut u32,
    ) -> i32;
    type EvtCloseFn = unsafe extern "system" fn(*mut c_void) -> i32;

    struct EvtGuard {
        h: *mut c_void,
        close: EvtCloseFn,
    }
    impl Drop for EvtGuard {
        fn drop(&mut self) {
            if !self.h.is_null() {
                unsafe { (self.close)(self.h) };
            }
        }
    }

    unsafe {
        let wevt = load_dll(&to_wide("wevtapi.dll"))?;
        let evt_query = resolve::<EvtQueryFn>(wevt, c"EvtQuery")?;
        let evt_next = resolve::<EvtNextFn>(wevt, c"EvtNext")?;
        let evt_render = resolve::<EvtRenderFn>(wevt, c"EvtRender")?;
        let evt_close = resolve::<EvtCloseFn>(wevt, c"EvtClose")?;

        let wide_target = to_wide(target);
        let flags = if is_file {
            EVT_QUERY_FILE_PATH | EVT_QUERY_FORWARD_DIRECTION
        } else {
            EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION
        };
        let query_handle = evt_query(
            std::ptr::null_mut(),
            wide_target.as_ptr(),
            std::ptr::null(),
            flags,
        );
        if query_handle.is_null() {
            let code = GetLastError();
            return Err(match code {
                ERROR_ACCESS_DENIED => format!(
                    "{target}: acesso negado ao Windows Event Log (canal protegido exige elevação)"
                ),
                ERROR_EVT_CHANNEL_NOT_FOUND => {
                    format!("{target}: canal não encontrado neste sistema (sensor ausente)")
                }
                other => format!("{target}: EvtQuery falhou (código Win32 {other})"),
            });
        }
        let _q_guard = EvtGuard {
            h: query_handle,
            close: evt_close,
        };

        let mut xml_blocks: Vec<String> = Vec::new();
        let mut total_bytes = "<Events></Events>".len();
        let mut batch = [std::ptr::null_mut::<c_void>(); 32];

        while xml_blocks.len() < max_events {
            let want = (max_events - xml_blocks.len()).min(batch.len()) as u32;
            let mut returned = 0u32;
            let ok = evt_next(
                query_handle,
                want,
                batch.as_mut_ptr(),
                2_000,
                0,
                &mut returned,
            );
            if ok == 0 {
                let err = GetLastError();
                if err == ERROR_NO_MORE_ITEMS {
                    break;
                }
                return Err(format!("{target}: EvtNext falhou (código Win32 {err})"));
            }
            for &raw_evt in &batch[..(returned as usize).min(batch.len())] {
                if raw_evt.is_null() {
                    continue;
                }
                let _e_guard = EvtGuard {
                    h: raw_evt,
                    close: evt_close,
                };
                let mut used = 0u32;
                let mut prop_count = 0u32;
                let _ = evt_render(
                    std::ptr::null_mut(),
                    raw_evt,
                    EVT_RENDER_EVENT_XML,
                    0,
                    std::ptr::null_mut(),
                    &mut used,
                    &mut prop_count,
                );
                if GetLastError() != ERROR_INSUFFICIENT_BUFFER
                    || used == 0
                    || used > MAX_EVENT_XML_BYTES
                {
                    continue;
                }
                let mut buf = vec![0u16; (used as usize).div_ceil(2)];
                if evt_render(
                    std::ptr::null_mut(),
                    raw_evt,
                    EVT_RENDER_EVENT_XML,
                    (buf.len() * 2) as u32,
                    buf.as_mut_ptr().cast(),
                    &mut used,
                    &mut prop_count,
                ) != 0
                {
                    let xml = utf16_nul_to_string(&buf);
                    if total_bytes.saturating_add(xml.len()) > MAX_REPLAY_BYTES {
                        break;
                    }
                    total_bytes += xml.len();
                    xml_blocks.push(xml);
                }
            }
            if returned == 0 || total_bytes >= MAX_REPLAY_BYTES {
                break;
            }
        }

        if !is_file {
            // Canal consultado em ordem reversa (mais recentes primeiro): restaura ordem crescente
            // de EventRecordID para preservar a verificação monotônica do replay.
            xml_blocks.reverse();
        }
        Ok(format!("<Events>{}</Events>", xml_blocks.join("")))
    }
}
