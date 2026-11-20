//! Comandos de análise da janela: mesmos motores e funções da CLI (ADR-014, T-GUI-01).

use std::path::{Path, PathBuf};

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::ScanReport;
use cerberus::engines::hash::HashIndex;
use cerberus::engines::yara::RuleSet;
use cerberus::scan::{Engines, Isolation, expand_selection, scan_paths_with};

use crate::history_cmd::{history_path, record};

/// Pacote base embutido: a GUI aplica as mesmas regras que `cerberus scan --rules`.
pub const RULES: &str = include_str!("../../../rules/cerberus-base.yar");
/// Lista de hashes vazia: completa o plano mínimo (ADR-004) como `--hashes` com lista vazia.
pub const EMPTY_HASHES: &[u8] = br#"{"name":"vazia","version":"desktop","entries":[]}"#;

pub fn engines() -> Result<Engines, String> {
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
pub fn valid_scan_id(id: &str) -> bool {
    id.len() <= 64
        && id.starts_with("scan-")
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Analisa os arquivos escolhidos no diálogo do sistema com as mesmas funções da CLI.
pub fn scan(paths: &[String], worker: PathBuf, scan_id: &str) -> Result<ScanReport, String> {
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

/// Remove campos pesados de detalhe técnico (`pe`, `worker`, `scanned_by`) que a interface
/// desktop não consome no IPC; o relatório canônico integral continua gravado no SQLite.
pub fn strip_for_desktop(mut report: ScanReport) -> ScanReport {
    for subject in &mut report.subjects {
        subject.pe = None;
        subject.worker = None;
        subject.scanned_by.clear();
    }
    report
}

#[derive(serde::Serialize)]
pub struct DesktopAnalysis {
    pub graph: cerberus::domain::graph::GraphPage,
    pub report: ScanReport,
}

pub fn desktop_analysis(report: ScanReport) -> DesktopAnalysis {
    DesktopAnalysis {
        graph: cerberus::domain::graph::replay(&report, None),
        report: strip_for_desktop(report),
    }
}

#[tauri::command]
pub async fn scan_files(paths: Vec<String>, scan_id: String) -> Result<DesktopAnalysis, String> {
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
