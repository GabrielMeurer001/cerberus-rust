//! Shell desktop do Cerberus (F4, ADR-014). O mesmo executável é a janela e o worker contido:
//! com o argumento `worker`, serve a análise isolada exatamente como `cerberus worker`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::ScanReport;
use cerberus::engines::hash::HashIndex;
use cerberus::engines::yara::RuleSet;
use cerberus::scan::{Engines, Isolation, expand_selection, scan_paths_with};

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

#[tauri::command]
async fn scan_files(paths: Vec<String>, scan_id: String) -> Result<ScanReport, String> {
    let worker = std::env::current_exe().map_err(|e| format!("executável do worker: {e}"))?;
    // A análise bloqueia por arquivo: fica fora da thread da interface.
    tauri::async_runtime::spawn_blocking(move || scan(&paths, worker, &scan_id))
        .await
        .map_err(|e| format!("análise interrompida: {e}"))?
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("worker") {
        return cerberus::worker::serve();
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![scan_files])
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
        let _ = std::fs::remove_dir_all(dir);
    }
}
