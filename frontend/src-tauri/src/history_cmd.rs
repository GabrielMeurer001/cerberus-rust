//! Histórico local da janela (F4.3, ADR-011): lista, reabertura e grafo por cursor.

use std::path::{Path, PathBuf};

use cerberus::domain::contract::{Assessment, ReadStatus, ScanReport};
use cerberus::domain::history::Sighting;
use cerberus::domain::privacy::{LocalIdentity, redact_report};
use cerberus::history;
use cerberus::store::sqlite::SqliteHistory;

use crate::scan_cmd::{DesktopAnalysis, desktop_analysis};

/// Histórico local da janela (F4.3, ADR-011): só neste computador, em `%LOCALAPPDATA%\Cerberus`.
pub fn history_path() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA indisponível")?;
    let dir = PathBuf::from(base).join("Cerberus");
    std::fs::create_dir_all(&dir).map_err(|e| format!("pasta do histórico: {e}"))?;
    Ok(dir.join("historico.sqlite"))
}

/// Linha da lista de análises: contagens calculadas em Rust sobre os valores gravados.
#[derive(serde::Serialize)]
pub struct HistoryRow {
    pub scan_id: String,
    pub started_unix_ms: u64,
    pub duration_ms: u64,
    pub files: Vec<String>,
    pub attention: usize,
    pub complete: usize,
    pub count: usize,
    pub errors: bool,
}

pub fn history_rows(db: &Path) -> Result<Vec<HistoryRow>, String> {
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
pub fn record(db: &Path, report: &ScanReport) {
    let recorded = SqliteHistory::open(db)
        .map_err(|e| e.to_string())
        .and_then(|mut store| history::record_scan(&mut store, report).map_err(|e| e.to_string()));
    if let Err(e) = recorded {
        eprintln!("histórico: {e}");
    }
}

#[tauri::command]
pub async fn history_list() -> Result<Vec<HistoryRow>, String> {
    tauri::async_runtime::spawn_blocking(|| history_rows(&history_path()?))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn history_show(scan_id: String) -> Result<Option<DesktopAnalysis>, String> {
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
pub async fn history_graph(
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

#[tauri::command]
pub async fn history_find_hash(sha256: String) -> Result<Vec<Sighting>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let db = history_path()?;
        if !db.is_file() {
            return Ok(Vec::new());
        }
        let store = SqliteHistory::open(&db).map_err(|e| e.to_string())?;
        history::find_by_sha256(&store, &sha256).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Apaga o histórico local inteiro (pendência do ADR-014). A janela confirma antes de chamar.
#[tauri::command]
pub async fn history_clear() -> Result<usize, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let mut store = SqliteHistory::open(&history_path()?).map_err(|e| e.to_string())?;
        history::clear(&mut store).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Identidade deste Windows para redigir exportações (SEC-02): perfil, usuário e máquina.
pub fn local_identity() -> LocalIdentity {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    LocalIdentity {
        profile_dir: var("USERPROFILE"),
        user: var("USERNAME"),
        host: var("COMPUTERNAME"),
    }
}

/// Relatório gravado, com caminhos e nomes pessoais redigidos, para a janela exportar.
#[tauri::command]
pub async fn history_export(scan_id: String) -> Result<Option<ScanReport>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = SqliteHistory::open(&history_path()?).map_err(|e| e.to_string())?;
        Ok(history::show(&store, &scan_id)
            .map_err(|e| e.to_string())?
            .map(|r| redact_report(r, &local_identity())))
    })
    .await
    .map_err(|e| e.to_string())?
}
