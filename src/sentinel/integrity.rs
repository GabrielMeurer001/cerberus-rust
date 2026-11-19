//! Integridade e postura do Windows em modo somente leitura (S2, Vol. 05 p. 7, ADR-020).
//! Distingue corrupção de componentes, estado de proteção e mudanças de baseline (FIM),
//! sem executar `/scannow`, `/RestoreHealth` nem alterar firewall, Defender ou registro.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::UNIX_EPOCH;

use crate::domain::sentinel::{
    BaselineChangeKind, BaselineDiffEntry, BaselineFileState, ComponentCheck, IntegrityReport,
    IntegrityVerdict, ProtectionState, SENTINEL_SCHEMA_VERSION, ServiceRecord, StartupEntry,
};
use crate::sentinel::process::{collect_services, inspect_file_artifact, now_unix_ms};

/// Normaliza saída de console do Windows (remove NUL de UTF-16LE e compacta espaços).
fn normalize_console_text(raw: &str) -> String {
    let without_nul: String = raw.chars().filter(|&c| c != '\0').collect();
    without_nul.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Interpreta a saída de `sfc /verifyonly` em `pt-BR` ou `en-US`.
/// Qualquer saída não reconhecida ou truncada resulta em `IntegrityVerdict::Unknown`, nunca `Intact`.
pub fn parse_sfc_verify_output(
    exit_code: Option<i32>,
    raw_output: &str,
    duration_ms: u64,
) -> ComponentCheck {
    let cleaned = normalize_console_text(raw_output);
    let lower = cleaned.to_lowercase();
    let excerpt: String = cleaned.chars().take(320).collect();

    let (verdict, summary) = if lower.contains("must be an administrator")
        || lower.contains("deve ser um administrador")
    {
        (
            IntegrityVerdict::ElevationRequired,
            "sfc /verifyonly requer sessão elevada de administrador".to_string(),
        )
    } else if lower.contains("did not find any integrity violations")
        || lower.contains("não encontrou nenhuma violação de integridade")
        || lower.contains("nao encontrou nenhuma violacao de integridade")
    {
        (
            IntegrityVerdict::Intact,
            "SFC verificou os arquivos protegidos sem encontrar violações".to_string(),
        )
    } else if lower.contains("found integrity violations")
        || lower.contains("encontrou violações de integridade")
        || lower.contains("encontrou violacoes de integridade")
    {
        (
            IntegrityVerdict::ViolationDetected,
            "SFC relatou violações de integridade em arquivos protegidos (somente verificação)"
                .to_string(),
        )
    } else if lower.contains("could not perform the requested operation")
        || lower.contains("não pôde executar a operação solicitada")
        || lower.contains("nao pode executar a operacao solicitada")
    {
        (
            IntegrityVerdict::Failed,
            "SFC não pôde concluir a operação solicitada".to_string(),
        )
    } else {
        (
            IntegrityVerdict::Unknown,
            "saída do SFC não reconhecida pelas regras de idioma testadas; preservada como desconhecida".to_string(),
        )
    };

    ComponentCheck {
        component: "sfc".into(),
        command: "sfc /verifyonly".into(),
        verdict,
        exit_code,
        duration_ms,
        summary,
        raw_excerpt: excerpt,
    }
}

/// Interpreta a saída de `DISM /Online /Cleanup-Image /ScanHealth` em `pt-BR` ou `en-US`.
/// Qualquer saída não reconhecida resulta em `IntegrityVerdict::Unknown`, nunca `Intact`.
pub fn parse_dism_scanhealth_output(
    exit_code: Option<i32>,
    raw_output: &str,
    duration_ms: u64,
) -> ComponentCheck {
    let cleaned = normalize_console_text(raw_output);
    let lower = cleaned.to_lowercase();
    let excerpt: String = cleaned.chars().take(320).collect();

    let (verdict, summary) = if lower.contains("error: 740")
        || lower.contains("elevated permissions are required")
        || lower.contains("permissões elevadas são necessárias")
        || lower.contains("permissoes elevadas sao necessarias")
    {
        (
            IntegrityVerdict::ElevationRequired,
            "DISM /ScanHealth requer permissões elevadas (erro 740)".to_string(),
        )
    } else if lower.contains("no component store corruption detected")
        || lower.contains("nenhuma corrupção de armazenamento de componentes detectada")
        || lower.contains("nenhuma corrupcao de armazenamento de componentes detectada")
    {
        (
            IntegrityVerdict::Intact,
            "DISM /ScanHealth não detectou corrupção no armazenamento de componentes".to_string(),
        )
    } else if lower.contains("the component store is repairable")
        || lower.contains("component store corruption")
        || lower.contains("is not repairable")
        || lower.contains("armazenamento de componentes é reparável")
        || lower.contains("armazenamento de componentes e reparavel")
        || lower.contains("não é reparável")
        || lower.contains("nao e reparavel")
    {
        (
            IntegrityVerdict::ViolationDetected,
            "DISM /ScanHealth detectou corrupção no armazenamento de componentes (somente verificação)"
                .to_string(),
        )
    } else {
        (
            IntegrityVerdict::Unknown,
            "saída do DISM não reconhecida pelas regras de idioma testadas; preservada como desconhecida".to_string(),
        )
    };

    ComponentCheck {
        component: "dism".into(),
        command: "DISM /Online /Cleanup-Image /ScanHealth".into(),
        verdict,
        exit_code,
        duration_ms,
        summary,
        raw_excerpt: excerpt,
    }
}

/// Deriva o estado de postura de um serviço de proteção distinguindo `Unavailable` de `Disabled` (`WIN-01`).
pub fn service_protection_state(
    services: &[ServiceRecord],
    service_name: &str,
    inventory_available: bool,
) -> ProtectionState {
    if !inventory_available {
        return ProtectionState::Unavailable;
    }
    let Some(svc) = services
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(service_name))
    else {
        return ProtectionState::Unavailable;
    };
    match svc.state.as_str() {
        "running" => ProtectionState::Active,
        "stopped" => ProtectionState::Disabled,
        _ => ProtectionState::Unknown,
    }
}

/// Calcula o baseline seletivo de integridade de arquivos (FIM) em Rust sobre os caminhos fornecidos.
pub fn compute_file_baseline(paths: &[&Path]) -> (Vec<BaselineFileState>, Vec<String>) {
    let mut states = Vec::new();
    let mut gaps = Vec::new();
    for path in paths {
        match inspect_file_artifact(path, 0) {
            Ok(artifact) => {
                let Some(sha256) = artifact.sha256 else {
                    gaps.push(format!(
                        "{}: arquivo excedeu o orçamento de hash do baseline",
                        path.display()
                    ));
                    continue;
                };
                let modified_unix_ms = std::fs::metadata(path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(0))
                    .unwrap_or(0);
                states.push(BaselineFileState {
                    locator: path.display().to_string(),
                    size: artifact.size.unwrap_or(0),
                    sha256,
                    modified_unix_ms,
                });
            }
            Err(e) => gaps.push(e),
        }
    }
    states.sort_by(|a, b| a.locator.cmp(&b.locator));
    (states, gaps)
}

/// Compara dois snapshots de baseline seletivo (FIM) e devolve adições, modificações e remoções.
pub fn diff_file_baseline(
    before: &[BaselineFileState],
    after: &[BaselineFileState],
) -> Vec<BaselineDiffEntry> {
    let before_map: BTreeMap<&str, &BaselineFileState> =
        before.iter().map(|b| (b.locator.as_str(), b)).collect();
    let after_map: BTreeMap<&str, &BaselineFileState> =
        after.iter().map(|a| (a.locator.as_str(), a)).collect();

    let mut diffs = Vec::new();
    for (loc, prev) in &before_map {
        match after_map.get(loc) {
            None => diffs.push(BaselineDiffEntry {
                locator: (*loc).to_string(),
                change: BaselineChangeKind::Removed,
                before_sha256: Some(prev.sha256.clone()),
                after_sha256: None,
            }),
            Some(curr) if curr.sha256 != prev.sha256 => diffs.push(BaselineDiffEntry {
                locator: (*loc).to_string(),
                change: BaselineChangeKind::Modified,
                before_sha256: Some(prev.sha256.clone()),
                after_sha256: Some(curr.sha256.clone()),
            }),
            Some(_) => {}
        }
    }
    for (loc, curr) in &after_map {
        if !before_map.contains_key(loc) {
            diffs.push(BaselineDiffEntry {
                locator: (*loc).to_string(),
                change: BaselineChangeKind::Added,
                before_sha256: None,
                after_sha256: Some(curr.sha256.clone()),
            });
        }
    }
    diffs
}

/// Enumera entradas nas pastas de inicialização automática do Windows em modo somente leitura.
pub fn collect_startup_entries() -> (Vec<StartupEntry>, Vec<String>) {
    let mut entries = Vec::new();
    let mut gaps = Vec::new();
    let mut candidates = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        candidates.push((
            "user_startup_folder",
            Path::new(&appdata).join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
        ));
    }
    if let Ok(progdata) = std::env::var("PROGRAMDATA") {
        candidates.push((
            "common_startup_folder",
            Path::new(&progdata).join("Microsoft\\Windows\\Start Menu\\Programs\\StartUp"),
        ));
    }

    for (location, folder) in candidates {
        if !folder.exists() {
            continue;
        }
        let read_dir = match std::fs::read_dir(&folder) {
            Ok(rd) => rd,
            Err(e) => {
                gaps.push(format!("{location} ({}): {}", folder.display(), e.kind()));
                continue;
            }
        };
        for item in read_dir.take(100) {
            let Ok(entry) = item else {
                continue;
            };
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let (sha256, signature_status) = match inspect_file_artifact(&path, 0) {
                Ok(art) => (art.sha256, art.signature_status),
                Err(_) => (None, None),
            };
            entries.push(StartupEntry {
                location: location.to_string(),
                name,
                target_path: path.display().to_string(),
                arguments_redacted: None,
                sha256,
                signature_status,
            });
        }
    }
    entries.sort_by(|a, b| {
        a.location
            .cmp(&b.location)
            .then_with(|| a.name.cmp(&b.name))
    });
    (entries, gaps)
}

/// Coleta o relatório imediato de integridade e postura sem executar comandos pesados de sistema.
pub fn collect_integrity_posture() -> IntegrityReport {
    let observed_at_unix_ms = now_unix_ms();
    let (services, svc_stage, mut gaps) = collect_services();
    let inv_ok = matches!(
        svc_stage.status,
        crate::domain::contract::StageStatus::Completed
    );
    let firewall = service_protection_state(&services, "mpssvc", inv_ok);
    let defender = service_protection_state(&services, "WinDefend", inv_ok);
    let (startup_entries, startup_gaps) = collect_startup_entries();
    gaps.extend(startup_gaps);

    IntegrityReport {
        schema_version: SENTINEL_SCHEMA_VERSION.to_string(),
        report_id: format!("integrity-{observed_at_unix_ms}"),
        observed_at_unix_ms,
        firewall_domain: firewall,
        firewall_private: firewall,
        firewall_public: firewall,
        defender_status: defender,
        components: Vec::new(),
        startup_entries,
        baseline_diffs: Vec::new(),
        gaps,
    }
}
