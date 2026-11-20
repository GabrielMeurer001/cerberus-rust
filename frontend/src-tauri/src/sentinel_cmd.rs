//! Comandos do Sentinel (ADR-020): somente leitura, gravando só em `sentinel.sqlite`.

use std::path::PathBuf;

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::ScanReport;
use cerberus::domain::sentinel::{EndpointSnapshot, IntegrityReport, NetworkFlow, ProcessRecord};
use cerberus::domain::sentinel::{InvestigationCase, OracleCaseView, ProcessKey, SentinelStore};
use cerberus::scan::Isolation;
use cerberus::sentinel;
use cerberus::store::sentinel::{SqliteSentinelStore, record_snapshot};

use crate::history_cmd::{history_path, record};
use crate::scan_cmd::{engines_with_models, strip_for_desktop};

#[derive(serde::Serialize)]
pub struct ProcessInspection {
    process: ProcessRecord,
    flows: Vec<NetworkFlow>,
}

#[derive(serde::Serialize)]
pub struct ProcessScanPair {
    process: ProcessRecord,
    report: ScanReport,
}

#[tauri::command]
pub async fn sentinel_snapshot() -> Result<EndpointSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let snapshot = sentinel::capture_snapshot();
        record_snapshot(&mut sentinel_store()?, &snapshot).map_err(|e| e.to_string())?;
        Ok(snapshot)
    })
    .await
    .map_err(|e| e.to_string())?
}

pub fn sentinel_store() -> Result<SqliteSentinelStore, String> {
    SqliteSentinelStore::open(&history_path()?.with_file_name("sentinel.sqlite"))
        .map_err(|e| e.to_string())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseBundle {
    case_data: InvestigationCase,
    oracle_view: OracleCaseView,
}

#[tauri::command]
pub async fn sentinel_list() -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        sentinel_store()?
            .recent_snapshot_ids()
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn sentinel_case(snapshot_id: String) -> Result<CaseBundle, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let record = sentinel_store()?
            .get_snapshot(&snapshot_id)
            .map_err(|e| e.to_string())?
            .ok_or("captura não encontrada")?;
        let mut case_data = sentinel::correlation::build_investigation_case(
            &snapshot_id,
            Some(&record.snapshot),
            &[],
            &[],
        );
        case_data
            .limitations
            .push("Timeline vazia: esta captura contém apenas observações do snapshot.".into());
        let oracle_view = sentinel::correlation::project_case_for_oracle(&case_data);
        Ok(CaseBundle {
            case_data,
            oracle_view,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn sentinel_inspect_pid(key: ProcessKey) -> Result<ProcessInspection, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (process, flows) = sentinel::inspect_instance(key.pid, Some(&key))?;
        Ok(ProcessInspection { process, flows })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn sentinel_scan_pid(key: ProcessKey) -> Result<ProcessScanPair, String> {
    let worker = std::env::current_exe().map_err(|e| format!("executável do worker: {e}"))?;
    tauri::async_runtime::spawn_blocking(move || {
        let models = cerberus::models::default_root().ok();
        let engines = engines_with_models(models.as_deref())?;
        let (process, report) = sentinel::scan_inspected(
            sentinel::inspect_instance(key.pid, Some(&key))?.0,
            Budget::default(),
            &Isolation::Worker(worker),
            &engines,
            None,
        )?;
        if let Ok(db) = history_path() {
            record(&db, &report);
        }
        Ok(ProcessScanPair {
            process,
            report: strip_for_desktop(report),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn sentinel_integrity() -> Result<IntegrityReport, String> {
    tauri::async_runtime::spawn_blocking(sentinel::integrity::collect_integrity_posture)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sentinel_replay(app: tauri::AppHandle) -> Result<Option<CaseBundle>, String> {
    use tauri_plugin_dialog::DialogExt;
    tauri::async_runtime::spawn_blocking(move || {
        let Some(file) = app
            .dialog()
            .file()
            .add_filter("Eventos Windows (XML / EVTX)", &["xml", "evtx"])
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let path = file.into_path().map_err(|e| e.to_string())?;
        let db = history_path()?.with_file_name("sentinel.sqlite");
        let case_data = sentinel::replay_export(&path, Some(&db))?;
        let oracle_view = sentinel::correlation::project_case_for_oracle(&case_data);
        Ok(Some(CaseBundle {
            case_data,
            oracle_view,
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn sentinel_eventlog(
    channel: String,
    limit: Option<usize>,
) -> Result<CaseBundle, String> {
    const ALLOWED_CHANNELS: &[&str] = &[
        "System",
        "Application",
        "Microsoft-Windows-Sysmon/Operational",
        "Security",
    ];
    if !ALLOWED_CHANNELS.contains(&channel.as_str()) {
        return Err(format!(
            "canal não autorizado na consulta rápida: {channel}"
        ));
    }
    let count = limit.unwrap_or(100).clamp(1, 200);
    tauri::async_runtime::spawn_blocking(move || {
        let db = history_path()?.with_file_name("sentinel.sqlite");
        let (_, case_data) = sentinel::query_eventlog_channel(&channel, count, Some(&db))?;
        let oracle_view = sentinel::correlation::project_case_for_oracle(&case_data);
        Ok(CaseBundle {
            case_data,
            oracle_view,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn sentinel_verify(
    check: sentinel::integrity::Diagnostic,
) -> Result<cerberus::domain::sentinel::ComponentCheck, String> {
    tauri::async_runtime::spawn_blocking(move || sentinel::integrity::verify_component(check))
        .await
        .map_err(|e| e.to_string())?
}

#[derive(Default)]
pub struct Baseline(std::sync::Mutex<Vec<cerberus::domain::sentinel::BaselineFileState>>);

#[derive(serde::Serialize)]
pub struct BaselineResult {
    files: usize,
    diffs: Vec<cerberus::domain::sentinel::BaselineDiffEntry>,
    gaps: Vec<String>,
}

#[tauri::command]
pub async fn sentinel_baseline(
    app: tauri::AppHandle,
    select: bool,
) -> Result<Option<BaselineResult>, String> {
    use tauri::Manager;
    use tauri_plugin_dialog::DialogExt;
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Baseline>();
        let mut baseline = state.0.try_lock().map_err(|_| "baseline em uso")?;
        let paths: Vec<PathBuf> = if select {
            let Some(files) = app
                .dialog()
                .file()
                .set_title("Selecionar arquivos para baseline")
                .blocking_pick_files()
            else {
                return Ok(None);
            };
            if files.len() > 32 {
                return Err("selecione até 32 arquivos".into());
            }
            files
                .into_iter()
                .map(|f| f.into_path().map_err(|e| e.to_string()))
                .collect::<Result<_, _>>()?
        } else {
            baseline.iter().map(|f| PathBuf::from(&f.locator)).collect()
        };
        let refs: Vec<_> = paths.iter().map(PathBuf::as_path).collect();
        let (current, gaps) = sentinel::integrity::compute_file_baseline(&refs);
        let diffs = if select {
            *baseline = current;
            Vec::new()
        } else {
            // Uma leitura negada não prova remoção. Só NotFound permite essa conclusão.
            sentinel::integrity::diff_file_baseline(&baseline, &current)
                .into_iter()
                .filter(|d| {
                    d.change != cerberus::domain::sentinel::BaselineChangeKind::Removed
                        || std::fs::metadata(&d.locator)
                            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                })
                .collect()
        };
        Ok(Some(BaselineResult {
            files: baseline.len(),
            diffs,
            gaps,
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}
