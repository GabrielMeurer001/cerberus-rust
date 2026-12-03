//! Quarentena real na janela (ADR-022): cofre em `%LOCALAPPDATA%\Cerberus`, ao lado do histórico.

use cerberus::domain::contract::ScanReport;
use cerberus::domain::quarantine::{QuarantineRecord, auto_targets};
use cerberus::quarantine::Vault;

use crate::history_cmd::history_path;

fn vault() -> Result<Vault, String> {
    let db = history_path()?;
    Vault::at(db.parent().ok_or("pasta do Cerberus indisponível")?)
}

/// Resultado da quarentena automática de um arquivo: movido (com o id) ou o motivo de não mover.
#[derive(serde::Serialize, Debug)]
pub struct Outcome {
    pub path: String,
    pub item_id: Option<String>,
    pub error: Option<String>,
}

/// Quarentena automática no fim da análise: só os arquivos que o núcleo decide (`auto_targets`).
pub fn auto_quarantine(vault: &Vault, report: &ScanReport) -> Vec<Outcome> {
    auto_targets(report)
        .into_iter()
        .map(|t| match vault.isolate(&t, &report.scan_id) {
            Ok(r) => Outcome {
                path: t.path,
                item_id: Some(r.item_id),
                error: None,
            },
            Err(e) => Outcome {
                path: t.path,
                item_id: None,
                error: Some(e),
            },
        })
        .collect()
}

pub fn quarantine_after_scan(report: &ScanReport) -> Vec<Outcome> {
    match vault() {
        Ok(v) => auto_quarantine(&v, report),
        Err(e) => auto_targets(report)
            .into_iter()
            .map(|t| Outcome {
                path: t.path,
                item_id: None,
                error: Some(e.clone()),
            })
            .collect(),
    }
}

#[tauri::command]
pub async fn quarantine_list() -> Result<Vec<QuarantineRecord>, String> {
    tauri::async_runtime::spawn_blocking(|| vault()?.list())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn quarantine_restore(item_id: String) -> Result<QuarantineRecord, String> {
    tauri::async_runtime::spawn_blocking(move || vault()?.restore(&item_id))
        .await
        .map_err(|e| e.to_string())?
}

/// Exclusão definitiva; a janela pede confirmação explícita antes de chamar.
#[tauri::command]
pub async fn quarantine_delete(item_id: String) -> Result<QuarantineRecord, String> {
    tauri::async_runtime::spawn_blocking(move || vault()?.delete(&item_id))
        .await
        .map_err(|e| e.to_string())?
}
