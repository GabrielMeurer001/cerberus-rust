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
use crate::sentinel::persistence::{
    ArtifactCache, collect_registry_startup, collect_scheduled_tasks, collect_wmi_subscriptions,
    inspect_cached_artifact, query_firewall_profiles,
};
use crate::sentinel::process::{collect_services, inspect_file_artifact, now_unix_ms};

const MAX_PERSISTENCE_ARTIFACTS: usize = 128;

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
        || lower.contains("precisa ser um administrador")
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

/// Enumera entradas nas pastas de inicialização automática e chaves de Registro
/// (`Run`, `RunOnce`, `Winlogon`, `IFEO`) em modo somente leitura.
pub fn collect_startup_entries() -> (Vec<StartupEntry>, Vec<String>) {
    let mut cache = ArtifactCache::new();
    let mut budget = MAX_PERSISTENCE_ARTIFACTS;
    collect_startup_entries_with_cache(&mut cache, &mut budget)
}

fn collect_startup_entries_with_cache(
    cache: &mut ArtifactCache,
    budget: &mut usize,
) -> (Vec<StartupEntry>, Vec<String>) {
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
            let target_str = path.display().to_string();
            let (sha256, signature_status) = inspect_cached_artifact(&target_str, cache, budget);
            entries.push(StartupEntry {
                location: location.to_string(),
                name,
                target_path: target_str,
                arguments_redacted: None,
                sha256,
                signature_status,
            });
        }
    }

    let (reg_entries, reg_gaps) = collect_registry_startup(cache, budget);
    entries.extend(reg_entries);
    gaps.extend(reg_gaps);

    entries.sort_by(|a, b| {
        a.location
            .cmp(&b.location)
            .then_with(|| a.name.cmp(&b.name))
    });
    (entries, gaps)
}

/// Coleta o relatório imediato de integridade e postura sem executar comandos pesados de sistema.
/// Traduz `WSC_SECURITY_PROVIDER_HEALTH` (`wscapi.h`): 0 bom, 1 não monitorado, 2 ruim, 3 adiado.
/// `None` é chamada que falhou: indisponível, nunca "desligado".
pub fn wsc_health_state(code: Option<i32>) -> ProtectionState {
    match code {
        Some(0) => ProtectionState::Active,
        Some(2 | 3) => ProtectionState::Disabled,
        Some(_) => ProtectionState::Unknown,
        None => ProtectionState::Unavailable,
    }
}

/// Saúde do antivírus pela Central de Segurança, só leitura e sem elevação.
#[cfg(windows)]
fn query_antivirus_health() -> (ProtectionState, Option<String>) {
    use super::win_dyn::{load_dll, resolve, to_wide};
    type WscHealthFn = unsafe extern "system" fn(u32, *mut i32) -> i32;
    const WSC_SECURITY_PROVIDER_ANTIVIRUS: u32 = 0x4;
    // SAFETY: wscapi.dll vem de System32 e a assinatura segue `WscGetSecurityProviderHealth`.
    let code = unsafe {
        load_dll(&to_wide("wscapi.dll"))
            .and_then(|dll| resolve::<WscHealthFn>(dll, c"WscGetSecurityProviderHealth"))
            .and_then(|f| {
                let mut health = 0i32;
                let hr = f(WSC_SECURITY_PROVIDER_ANTIVIRUS, &mut health);
                if hr >= 0 {
                    Ok(health)
                } else {
                    Err(format!("HRESULT 0x{hr:08x}"))
                }
            })
    };
    match code {
        Ok(h) => (wsc_health_state(Some(h)), None),
        Err(e) => (
            wsc_health_state(None),
            Some(format!("Central de Segurança indisponível: {e}")),
        ),
    }
}

#[cfg(not(windows))]
fn query_antivirus_health() -> (ProtectionState, Option<String>) {
    (
        wsc_health_state(None),
        Some("Central de Segurança existe só no Windows".into()),
    )
}

pub fn collect_integrity_posture() -> IntegrityReport {
    let observed_at_unix_ms = now_unix_ms();
    let (services, svc_stage, mut gaps) = collect_services();
    let inv_ok = matches!(
        svc_stage.status,
        crate::domain::contract::StageStatus::Completed
    );
    let firewall = service_protection_state(&services, "mpssvc", inv_ok);
    let defender = service_protection_state(&services, "WinDefend", inv_ok);
    let ((firewall_domain, firewall_private, firewall_public), fw_gaps) = query_firewall_profiles();
    gaps.extend(fw_gaps);
    let (antivirus_health, av_gap) = query_antivirus_health();
    gaps.extend(av_gap);

    let mut cache = ArtifactCache::new();
    let mut budget = MAX_PERSISTENCE_ARTIFACTS;
    let (startup_entries, startup_gaps) =
        collect_startup_entries_with_cache(&mut cache, &mut budget);
    gaps.extend(startup_gaps);

    let (scheduled_tasks, task_gaps) = collect_scheduled_tasks(&mut cache, &mut budget);
    gaps.extend(task_gaps);

    let (wmi_subscriptions, wmi_gaps) = collect_wmi_subscriptions();
    gaps.extend(wmi_gaps);

    IntegrityReport {
        schema_version: SENTINEL_SCHEMA_VERSION.to_string(),
        report_id: format!("integrity-{observed_at_unix_ms}"),
        observed_at_unix_ms,
        firewall_service: Some(firewall),
        firewall_domain,
        firewall_private,
        firewall_public,
        defender_status: defender,
        antivirus_health: Some(antivirus_health),
        components: Vec::new(),
        startup_entries,
        scheduled_tasks,
        wmi_subscriptions,
        baseline_diffs: Vec::new(),
        gaps,
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Diagnostic {
    Sfc,
    Dism,
}

/// Somente executáveis do diretório de sistema, com argumentos fixos e o token atual.
#[cfg(windows)]
pub fn verify_component(check: Diagnostic) -> Result<ComponentCheck, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    static RUNNING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = RUNNING
        .try_lock()
        .map_err(|_| "já existe uma verificação em andamento")?;
    let mut buf = [0u16; 512];
    // SAFETY: buffer gravável e capacidade em unidades UTF-16, conferida antes da leitura.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err("diretório do sistema indisponível".into());
    }
    let system = std::path::PathBuf::from(String::from_utf16_lossy(&buf[..len]));
    let (name, args): (_, &[&str]) = match check {
        Diagnostic::Sfc => ("sfc.exe", &["/verifyonly"]),
        Diagnostic::Dism => (
            "dism.exe",
            &["/English", "/Online", "/Cleanup-Image", "/ScanHealth"],
        ),
    };
    let started = std::time::Instant::now();
    let out = Command::new(system.join(name))
        .current_dir(system)
        .args(args)
        .creation_flags(0x08000000)
        .output()
        .map_err(|e| e.to_string())?;
    fn decode(bytes: &[u8]) -> String {
        let (pairs, _) = bytes.as_chunks::<2>();
        if bytes.starts_with(&[0xff, 0xfe]) || pairs.iter().take(64).any(|c| c[1] == 0) {
            let words: Vec<_> = pairs.iter().copied().map(u16::from_le_bytes).collect();
            String::from_utf16_lossy(&words)
        } else {
            String::from_utf8_lossy(bytes).into_owned()
        }
    }
    let output = format!("{} {}", decode(&out.stdout), decode(&out.stderr));
    let duration = started.elapsed().as_millis() as u64;
    let mut result = match check {
        Diagnostic::Sfc => parse_sfc_verify_output(out.status.code(), &output, duration),
        Diagnostic::Dism => parse_dism_scanhealth_output(out.status.code(), &output, duration),
    };
    if !out.status.success() && result.verdict == IntegrityVerdict::Intact {
        result.verdict = IntegrityVerdict::Failed;
        result.summary = "a verificação terminou com erro".into();
    }
    Ok(result)
}

#[cfg(not(windows))]
pub fn verify_component(_: Diagnostic) -> Result<ComponentCheck, String> {
    Err("verificação disponível apenas no Windows".into())
}
