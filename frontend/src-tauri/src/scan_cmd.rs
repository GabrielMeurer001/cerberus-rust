//! Comandos de análise da janela: mesmos motores e funções da CLI (ADR-014, T-GUI-01).

use std::path::{Path, PathBuf};

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::ScanReport;
use cerberus::engines::hash::HashIndex;
use cerberus::engines::yara::RuleSet;
use std::sync::atomic::{AtomicBool, Ordering};

use cerberus::scan::{
    Engines, Isolation, Progress, expand_selection, scan_paths_observed, tool_set_for,
};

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

/// Motores da janela mais os modelos que o usuário instalou (`cerberus models install`). Um
/// modelo instalado adulterado recusa a análise em vez de rodar sem ele em silêncio.
pub fn engines_with_models(models_root: Option<&Path>) -> Result<Engines, String> {
    let mut engines = engines()?;
    if let Some(root) = models_root {
        engines.model = cerberus::models::installed(root)?;
    }
    Ok(engines)
}

/// Analisa os arquivos escolhidos no diálogo do sistema com as mesmas funções da CLI: mesmo
/// `tool_set_for` para o perfil e os mesmos modelos que `--model` carregaria.
#[cfg(test)]
pub fn scan(
    paths: &[String],
    isolation: &Isolation,
    scan_id: &str,
    profile: &str,
    models_root: Option<&Path>,
    cancel: &AtomicBool,
) -> Result<ScanReport, String> {
    scan_observed(
        paths,
        isolation,
        scan_id,
        profile,
        models_root,
        cancel,
        &|_| {},
    )
}

/// Andamento enviado à janela: etapa, arquivos lidos, total e o arquivo atual.
#[derive(serde::Serialize, Clone, Debug)]
pub struct ScanProgress {
    /// `arquivos`, `modelos`, `ferramentas` ou `politica`.
    pub stage: &'static str,
    pub done: usize,
    pub total: usize,
    pub file: Option<String>,
}

impl ScanProgress {
    fn from(p: Progress, total: usize) -> Self {
        let (stage, done, file) = match p {
            Progress::File { index, path, .. } => {
                ("arquivos", index, Some(path.to_string_lossy().into_owned()))
            }
            Progress::Models => ("modelos", total, None),
            Progress::Tools => ("ferramentas", total, None),
            Progress::Policy => ("politica", total, None),
        };
        Self {
            stage,
            done,
            total,
            file,
        }
    }
}

/// Como `scan`, avisando `progress` antes de cada arquivo e de cada etapa.
pub fn scan_observed(
    paths: &[String],
    isolation: &Isolation,
    scan_id: &str,
    profile: &str,
    models_root: Option<&Path>,
    cancel: &AtomicBool,
    progress: &dyn Fn(ScanProgress),
) -> Result<ScanReport, String> {
    if paths.is_empty() {
        return Err("nenhum arquivo selecionado".into());
    }
    if !valid_scan_id(scan_id) {
        return Err(format!("identificador de análise inválido: {scan_id}"));
    }
    let tools = tool_set_for(profile, &[])?;
    let engines = engines_with_models(models_root)?;
    // Pastas viram os arquivos dentro delas, como na CLI.
    let selected: Vec<&Path> = paths.iter().map(Path::new).collect();
    let expanded = expand_selection(&selected)?;
    let paths: Vec<&Path> = expanded.iter().map(PathBuf::as_path).collect();
    let total = paths.len();
    let mut report = scan_paths_observed(
        &paths,
        Budget::default(),
        isolation,
        &engines,
        tools.as_ref(),
        cancel,
        &|p| progress(ScanProgress::from(p, total)),
    )
    .map_err(|c| c.to_string())?;
    report.scan_id = scan_id.to_string();
    Ok(report)
}

/// Remove detalhe técnico que a interface desktop não consome no IPC (`worker`, `scanned_by`); a
/// estrutura PE (`pe`) e as etapas seguem para o Inspetor. O relatório integral fica no SQLite.
pub fn strip_for_desktop(mut report: ScanReport) -> ScanReport {
    for subject in &mut report.subjects {
        subject.worker = None;
        subject.scanned_by.clear();
    }
    report
}

#[derive(serde::Serialize)]
pub struct DesktopAnalysis {
    pub graph: cerberus::domain::graph::GraphPage,
    pub report: ScanReport,
    /// Quarentena automática desta análise (vazio quando desligada).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub quarantined: Vec<crate::quarantine_cmd::Outcome>,
}

pub fn desktop_analysis(report: ScanReport) -> DesktopAnalysis {
    DesktopAnalysis {
        graph: cerberus::domain::graph::replay(&report, None),
        report: strip_for_desktop(report),
        quarantined: Vec::new(),
    }
}

/// Uma análise por vez na janela (AR-02): a segunda é recusada em vez de enfileirada.
static RUNNING: AtomicBool = AtomicBool::new(false);
/// Pedido de cancelamento da análise em andamento.
static CANCEL: AtomicBool = AtomicBool::new(false);

/// Libera a vaga ao terminar, mesmo se a análise falhar ou entrar em pânico.
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

/// Ocupa a vaga de análise; `None` se já houver uma em andamento.
pub fn take_slot() -> Option<impl Drop> {
    RUNNING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .ok()
        .map(|_| {
            CANCEL.store(false, Ordering::SeqCst);
            Slot
        })
}

#[tauri::command]
pub fn scan_cancel() {
    CANCEL.store(true, Ordering::SeqCst);
}

#[tauri::command]
pub async fn scan_files(
    paths: Vec<String>,
    scan_id: String,
    profile: Option<String>,
    auto_quarantine: Option<bool>,
    on_progress: tauri::ipc::Channel<ScanProgress>,
) -> Result<DesktopAnalysis, String> {
    let worker = std::env::current_exe().map_err(|e| format!("executável do worker: {e}"))?;
    let profile = profile.unwrap_or_else(|| "rapido".into());
    // A análise bloqueia por arquivo: fica fora da thread da interface.
    tauri::async_runtime::spawn_blocking(move || {
        let _slot = take_slot().ok_or("já existe uma análise em andamento")?;
        let models = cerberus::models::default_root().ok();
        // Cancelada, a análise volta como erro e não chega ao histórico.
        // Andamento é só exibição: janela fechada ou canal com erro não interrompe a análise.
        let report = scan_observed(
            &paths,
            &Isolation::Worker(worker),
            &scan_id,
            &profile,
            models.as_deref(),
            &CANCEL,
            &|p| {
                let _ = on_progress.send(p);
            },
        )?;
        if let Ok(db) = history_path() {
            record(&db, &report);
        }
        // Desligada por padrão: só move com a opção ligada pelo usuário em Configurações.
        let quarantined = if auto_quarantine.unwrap_or(false) {
            crate::quarantine_cmd::quarantine_after_scan(&report)
        } else {
            Vec::new()
        };
        Ok(DesktopAnalysis {
            quarantined,
            ..desktop_analysis(report)
        })
    })
    .await
    .map_err(|e| format!("análise interrompida: {e}"))?
}

#[derive(serde::Serialize)]
pub struct ToolOption {
    id: String,
    name: String,
    version: String,
    /// `ready`, `missing` ou `hash_mismatch` (como em `cerberus tools list`).
    state: &'static str,
}

#[derive(serde::Serialize)]
pub struct ModelOption {
    domain: String,
    id: String,
    /// `decides` só para booster em `VALIDATED_ML`; o resto fica em `shadow`.
    effect: &'static str,
}

/// O que a janela pode oferecer: perfis, ferramentas instaladas e modelos instalados. Só leitura.
#[derive(serde::Serialize)]
pub struct ScanOptions {
    pub profiles: Vec<&'static str>,
    pub tools: Vec<ToolOption>,
    pub models: Vec<ModelOption>,
    pub models_error: Option<String>,
}

pub fn scan_options_at(tools_root: Option<&Path>, models_root: Option<&Path>) -> ScanOptions {
    let tools = cerberus::tools::manifest()
        .into_iter()
        .map(|spec| {
            let state = match tools_root.map(|r| cerberus::tools::installed(r, &spec)) {
                Some(cerberus::tools::Installed::Ready) => "ready",
                Some(cerberus::tools::Installed::HashMismatch) => "hash_mismatch",
                _ => "missing",
            };
            ToolOption {
                id: spec.tool_id,
                name: spec.name,
                version: spec.version,
                state,
            }
        })
        .collect();
    let (models, models_error) = match models_root.map(cerberus::models::installed) {
        Some(Err(e)) => (Vec::new(), Some(e)),
        Some(Ok(Some(model))) => (
            model
                .boosters()
                .into_iter()
                .map(|(domain, id)| ModelOption {
                    effect: if cerberus::domain::policy::VALIDATED_ML.contains(&id.as_str()) {
                        "decides"
                    } else {
                        "shadow"
                    },
                    domain,
                    id,
                })
                .collect(),
            None,
        ),
        _ => (Vec::new(), None),
    };
    ScanOptions {
        profiles: cerberus::scan::PROFILES.to_vec(),
        tools,
        models,
        models_error,
    }
}

#[tauri::command]
pub async fn scan_options() -> Result<ScanOptions, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let tools = cerberus::tools::default_root().ok();
        let models = cerberus::models::default_root().ok();
        scan_options_at(tools.as_deref(), models.as_deref())
    })
    .await
    .map_err(|e| e.to_string())
}
