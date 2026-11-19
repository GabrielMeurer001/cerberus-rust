//! Shell desktop do Cerberus (F4, ADR-014). O mesmo executável é a janela e o worker contido:
//! com o argumento `worker`, serve a análise isolada exatamente como `cerberus worker`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::{Assessment, ReadStatus, ScanReport};
use cerberus::engines::hash::HashIndex;
use cerberus::engines::yara::RuleSet;
use cerberus::history;
use cerberus::scan::{Engines, Isolation, expand_selection, scan_paths_with};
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

fn history_rows(db: &Path) -> Result<Vec<HistoryRow>, String> {
    let store = SqliteHistory::open(db).map_err(|e| e.to_string())?;
    // shortcut: lê os relatórios inteiros da página; trocar por consulta de contagens se ficar lento.
    let reports = history::list(&store, 0, 200).map_err(|e| e.to_string())?;
    Ok(reports
        .into_iter()
        .map(|r| HistoryRow {
            files: r
                .subjects
                .iter()
                .filter(|s| s.parent_id.is_none())
                .map(|s| s.locator.clone())
                .collect(),
            attention: r
                .findings
                .iter()
                .filter(|f| {
                    matches!(
                        f.assessment,
                        Assessment::ThreatIdentified | Assessment::Suspicious
                    )
                })
                .count(),
            complete: r
                .subjects
                .iter()
                .filter(|s| s.read_status == ReadStatus::Complete)
                .count(),
            count: r.subjects.len(),
            errors: r
                .subjects
                .iter()
                .any(|s| matches!(s.read_status, ReadStatus::IoError | ReadStatus::ParserError)),
            scan_id: r.scan_id,
            started_unix_ms: r.started_unix_ms,
            duration_ms: r.duration_ms,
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

#[tauri::command]
async fn scan_files(paths: Vec<String>, scan_id: String) -> Result<ScanReport, String> {
    let worker = std::env::current_exe().map_err(|e| format!("executável do worker: {e}"))?;
    // A análise bloqueia por arquivo: fica fora da thread da interface.
    tauri::async_runtime::spawn_blocking(move || {
        let report = scan(&paths, worker, &scan_id)?;
        if let Ok(db) = history_path() {
            record(&db, &report);
        }
        Ok(report)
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
async fn history_show(scan_id: String) -> Result<Option<ScanReport>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = SqliteHistory::open(&history_path()?).map_err(|e| e.to_string())?;
        history::show(&store, &scan_id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("worker") {
        return cerberus::worker::serve();
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            scan_files,
            history_list,
            history_show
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
        let _ = std::fs::remove_dir_all(dir);
    }
}
