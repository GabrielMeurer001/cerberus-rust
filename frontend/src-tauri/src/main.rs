//! Shell desktop do Cerberus (F4, ADR-014). O mesmo executável é a janela e o worker contido:
//! com o argumento `worker`, serve a análise isolada exatamente como `cerberus worker`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::{Assessment, ReadStatus, ScanReport};
use cerberus::domain::sentinel::{EndpointSnapshot, IntegrityReport, NetworkFlow, ProcessRecord};
use cerberus::domain::sentinel::{InvestigationCase, OracleCaseView, ProcessKey, SentinelStore};
use cerberus::engines::hash::HashIndex;
use cerberus::engines::yara::RuleSet;
use cerberus::history;
use cerberus::scan::{Engines, Isolation, expand_selection, scan_paths_with};
use cerberus::sentinel;
use cerberus::store::sentinel::{SqliteSentinelStore, record_snapshot};
use cerberus::store::sqlite::SqliteHistory;

/// Pacote base embutido: a GUI aplica as mesmas regras que `cerberus scan --rules`.
const RULES: &str = include_str!("../../../rules/cerberus-base.yar");
/// Lista de hashes vazia: completa o plano mínimo (ADR-004) como `--hashes` com lista vazia.
const EMPTY_HASHES: &[u8] = br#"{"name":"vazia","version":"desktop","entries":[]}"#;

fn engines() -> Result<Engines, String> {
    Ok(Engines {
        hashes: HashIndex::from_sources(&[("lista-vazia".to_string(), EMPTY_HASHES.to_vec())])?,
        rules: Some(RuleSet::compile(&[(
            "cerberus-base.yar".to_string(),
            RULES.to_string(),
        )])?),
        model: None,
    })
}

/// ID que a janela dá à sessão: o relatório leva o mesmo, e a tela de resultado confere os dois.
fn valid_scan_id(id: &str) -> bool {
    id.len() <= 64
        && id.starts_with("scan-")
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Analisa os arquivos escolhidos no diálogo do sistema com as mesmas funções da CLI.
fn scan(paths: &[String], worker: PathBuf, scan_id: &str) -> Result<ScanReport, String> {
    if paths.is_empty() {
        return Err("nenhum arquivo selecionado".into());
    }
    if !valid_scan_id(scan_id) {
        return Err(format!("identificador de análise inválido: {scan_id}"));
    }
    let engines = engines()?;
    // Pastas viram os arquivos dentro delas, como na CLI.
    let selected: Vec<&Path> = paths.iter().map(Path::new).collect();
    let expanded = expand_selection(&selected)?;
    let paths: Vec<&Path> = expanded.iter().map(PathBuf::as_path).collect();
    let mut report = scan_paths_with(
        &paths,
        Budget::default(),
        &Isolation::Worker(worker),
        &engines,
    );
    report.scan_id = scan_id.to_string();
    Ok(report)
}

/// Histórico local da janela (F4.3, ADR-011): só neste computador, em `%LOCALAPPDATA%\Cerberus`.
fn history_path() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA indisponível")?;
    let dir = PathBuf::from(base).join("Cerberus");
    std::fs::create_dir_all(&dir).map_err(|e| format!("pasta do histórico: {e}"))?;
    Ok(dir.join("historico.sqlite"))
}

/// Linha da lista de análises: contagens calculadas em Rust sobre os valores gravados.
#[derive(serde::Serialize)]
struct HistoryRow {
    scan_id: String,
    started_unix_ms: u64,
    duration_ms: u64,
    files: Vec<String>,
    attention: usize,
    complete: usize,
    count: usize,
    errors: bool,
}

/// Remove campos pesados de detalhe técnico (`pe`, `worker`, `scanned_by`) que a interface
/// desktop não consome no IPC; o relatório canônico integral continua gravado no SQLite.
fn strip_for_desktop(mut report: ScanReport) -> ScanReport {
    for subject in &mut report.subjects {
        subject.pe = None;
        subject.worker = None;
        subject.scanned_by.clear();
    }
    report
}

fn history_rows(db: &Path) -> Result<Vec<HistoryRow>, String> {
    let store = SqliteHistory::open(db).map_err(|e| e.to_string())?;
    let facts = history::list_facts(&store, 0, 200).map_err(|e| e.to_string())?;
    Ok(facts
        .into_iter()
        .map(|f| HistoryRow {
            files: f.top_locators,
            attention: f
                .assessments
                .iter()
                .filter(|a| matches!(a, Assessment::ThreatIdentified | Assessment::Suspicious))
                .count(),
            complete: f
                .read_statuses
                .iter()
                .filter(|s| **s == ReadStatus::Complete)
                .count(),
            count: f.read_statuses.len(),
            errors: f
                .read_statuses
                .iter()
                .any(|s| matches!(s, ReadStatus::IoError | ReadStatus::ParserError)),
            scan_id: f.scan_id,
            started_unix_ms: f.started_unix_ms,
            duration_ms: f.duration_ms,
        })
        .collect())
}

/// Grava a análise no histórico; o relatório sai mesmo se a gravação falhar, como na CLI.
fn record(db: &Path, report: &ScanReport) {
    let recorded = SqliteHistory::open(db)
        .map_err(|e| e.to_string())
        .and_then(|mut store| history::record_scan(&mut store, report).map_err(|e| e.to_string()));
    if let Err(e) = recorded {
        eprintln!("histórico: {e}");
    }
}

#[derive(serde::Serialize)]
struct DesktopAnalysis {
    graph: cerberus::domain::graph::GraphPage,
    report: ScanReport,
}

fn desktop_analysis(report: ScanReport) -> DesktopAnalysis {
    DesktopAnalysis {
        graph: cerberus::domain::graph::replay(&report, None),
        report: strip_for_desktop(report),
    }
}

#[tauri::command]
async fn scan_files(paths: Vec<String>, scan_id: String) -> Result<DesktopAnalysis, String> {
    let worker = std::env::current_exe().map_err(|e| format!("executável do worker: {e}"))?;
    // A análise bloqueia por arquivo: fica fora da thread da interface.
    tauri::async_runtime::spawn_blocking(move || {
        let report = scan(&paths, worker, &scan_id)?;
        if let Ok(db) = history_path() {
            record(&db, &report);
        }
        Ok(desktop_analysis(report))
    })
    .await
    .map_err(|e| format!("análise interrompida: {e}"))?
}

#[tauri::command]
async fn history_list() -> Result<Vec<HistoryRow>, String> {
    tauri::async_runtime::spawn_blocking(|| history_rows(&history_path()?))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn history_show(scan_id: String) -> Result<Option<DesktopAnalysis>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = SqliteHistory::open(&history_path()?).map_err(|e| e.to_string())?;
        Ok(history::show(&store, &scan_id)
            .map_err(|e| e.to_string())?
            .map(desktop_analysis))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn history_graph(
    scan_id: String,
    after: usize,
) -> Result<Option<cerberus::domain::graph::GraphPage>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = SqliteHistory::open(&history_path()?).map_err(|e| e.to_string())?;
        Ok(history::show(&store, &scan_id)
            .map_err(|e| e.to_string())?
            .map(|r| cerberus::domain::graph::replay(&r, Some(after))))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(serde::Serialize)]
struct ProcessInspection {
    process: ProcessRecord,
    flows: Vec<NetworkFlow>,
}

#[derive(serde::Serialize)]
struct ProcessScanPair {
    process: ProcessRecord,
    report: ScanReport,
}

#[tauri::command]
async fn sentinel_snapshot() -> Result<EndpointSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let snapshot = sentinel::capture_snapshot();
        record_snapshot(&mut sentinel_store()?, &snapshot).map_err(|e| e.to_string())?;
        Ok(snapshot)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn sentinel_store() -> Result<SqliteSentinelStore, String> {
    SqliteSentinelStore::open(&history_path()?.with_file_name("sentinel.sqlite"))
        .map_err(|e| e.to_string())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct CaseBundle {
    case_data: InvestigationCase,
    oracle_view: OracleCaseView,
}

#[tauri::command]
async fn sentinel_list() -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        sentinel_store()?
            .recent_snapshot_ids()
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn sentinel_case(snapshot_id: String) -> Result<CaseBundle, String> {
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
async fn sentinel_inspect_pid(key: ProcessKey) -> Result<ProcessInspection, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (process, flows) = sentinel::inspect_instance(key.pid, Some(&key))?;
        Ok(ProcessInspection { process, flows })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn sentinel_scan_pid(key: ProcessKey) -> Result<ProcessScanPair, String> {
    let worker = std::env::current_exe().map_err(|e| format!("executável do worker: {e}"))?;
    tauri::async_runtime::spawn_blocking(move || {
        let engines = engines()?;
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
async fn sentinel_integrity() -> Result<IntegrityReport, String> {
    tauri::async_runtime::spawn_blocking(sentinel::integrity::collect_integrity_posture)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sentinel_replay(app: tauri::AppHandle) -> Result<Option<CaseBundle>, String> {
    use tauri_plugin_dialog::DialogExt;
    tauri::async_runtime::spawn_blocking(move || {
        let Some(file) = app
            .dialog()
            .file()
            .add_filter("Sysmon XML", &["xml"])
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
async fn sentinel_verify(
    check: sentinel::integrity::Diagnostic,
) -> Result<cerberus::domain::sentinel::ComponentCheck, String> {
    tauri::async_runtime::spawn_blocking(move || sentinel::integrity::verify_component(check))
        .await
        .map_err(|e| e.to_string())?
}

#[derive(Default)]
struct Baseline(std::sync::Mutex<Vec<cerberus::domain::sentinel::BaselineFileState>>);

#[derive(serde::Serialize)]
struct BaselineResult {
    files: usize,
    diffs: Vec<cerberus::domain::sentinel::BaselineDiffEntry>,
    gaps: Vec<String>,
}

#[tauri::command]
async fn sentinel_baseline(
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

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("worker") {
        return cerberus::worker::serve();
    }
    tauri::Builder::default()
        .manage(Baseline::default())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            scan_files,
            history_list,
            history_show,
            history_graph,
            sentinel_snapshot,
            sentinel_case,
            sentinel_list,
            sentinel_replay,
            sentinel_verify,
            sentinel_baseline,
            sentinel_inspect_pid,
            sentinel_scan_pid,
            sentinel_integrity
        ])
        .run(tauri::generate_context!())
        .expect("falha ao iniciar a janela do Cerberus");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Paridade CLI/GUI: o shell usa os mesmos motores que `cerberus scan --rules
    /// rules/cerberus-base.yar --hashes <lista vazia>`, com o mesmo identificador de regras.
    #[test]
    fn t_gui_01_motores_iguais_aos_da_cli() {
        let gui = engines().unwrap();
        let dir = std::env::temp_dir().join(format!("cerberus-t-gui-01-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let hashes = dir.join("vazia.json");
        std::fs::write(&hashes, EMPTY_HASHES).unwrap();
        let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/cerberus-base.yar");
        let cli = cerberus::scan::load_engines(&[hashes.as_path()], &[rules.as_path()]).unwrap();
        assert_eq!(
            gui.rules.as_ref().unwrap().engine_id(),
            cli.rules.as_ref().unwrap().engine_id(),
            "T-GUI-01/regras-iguais"
        );
        assert_eq!(
            gui.hashes.engine_ids().len(),
            cli.hashes.engine_ids().len(),
            "T-GUI-01/lista-de-hashes"
        );
        assert!(
            scan(&[], PathBuf::new(), "scan-1").is_err(),
            "T-GUI-01/selecao-vazia-recusada"
        );
        // id-da-sessao: só o formato da CLI (`scan-...`) entra no relatório.
        for (id, ok) in [
            ("scan-1795035854602-1", true),
            ("desktop-1", false),
            ("scan-../x", false),
            ("", false),
        ] {
            assert_eq!(valid_scan_id(id), ok, "T-GUI-01/id-da-sessao: {id}");
        }
        // historico-local: a análise gravada volta na lista com as contagens dos valores gravados.
        let db = dir.join("historico.sqlite");
        let _ = std::fs::remove_file(&db);
        let text = dir.join("notas.txt");
        std::fs::write(&text, b"texto inerte").unwrap();
        let mut report = cerberus::scan::scan_paths(&[text.as_path()], Budget::default());
        report.scan_id = "scan-1-1".into();
        record(&db, &report);
        record(&db, &report);
        let rows = history_rows(&db).unwrap();
        assert_eq!(rows.len(), 1, "T-GUI-01/historico-local: idempotente");
        assert_eq!(rows[0].scan_id, "scan-1-1", "T-GUI-01/historico-local");
        assert_eq!(
            (rows[0].count, rows[0].attention),
            (1, 0),
            "T-GUI-01/historico-local: contagens"
        );
        // ipc-enxuto: strip_for_desktop omite campos pesados que a UI não consome e preserva o resto.
        let mut heavy = report.clone();
        heavy.subjects[0].scanned_by.push("yara-x".into());
        let slim = strip_for_desktop(heavy);
        assert!(slim.subjects[0].pe.is_none() && slim.subjects[0].worker.is_none());
        assert!(slim.subjects[0].scanned_by.is_empty());
        assert_eq!(slim.subjects[0].locator, report.subjects[0].locator);
        assert_eq!(slim.findings.len(), report.findings.len());
        let reopened = SqliteHistory::open(&db).unwrap();
        let stored = history::show(&reopened, "scan-1-1").unwrap().unwrap();
        assert_eq!(
            desktop_analysis(stored.clone()).graph,
            cerberus::domain::graph::replay(&stored, None),
            "T-GUI-01/paridade-grafo-cli-desktop"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
