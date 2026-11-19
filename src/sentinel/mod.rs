//! Orquestração do Cerberus Sentinel: snapshots locais de processos/serviços e conexões TCP/UDP,
//! integridade do Windows, timeline de eventos, casos correlacionados e ponte somente leitura com
//! o Binary Inspector (`cerberus::scan`, Vol. 05, ADR-020).

pub mod correlation;
pub mod integrity;
pub mod network;
pub mod process;
pub mod timeline;

use std::path::Path;
use std::time::Instant;

use crate::domain::budget::Budget;
use crate::domain::contract::ScanReport;
use crate::domain::sentinel::{
    EndpointSnapshot, NetworkFlow, ProcessRecord, SENTINEL_SCHEMA_VERSION, link_flows_and_services,
};
use crate::scan::{Engines, Isolation, ToolSet, scan_paths_with_tools};

use self::network::collect_network_flows;
use self::process::{
    collect_processes, collect_services, host_identity, inspect_process_artifact, now_unix_ms,
};

/// Captura um snapshot completo sob demanda de processos, serviços e conexões TCP/UDP (`S1`).
pub fn capture_snapshot() -> EndpointSnapshot {
    let started = Instant::now();
    let observed_at_unix_ms = now_unix_ms();
    let (host_id, boot_id) = host_identity();

    let (processes, proc_stage, mut gaps) = collect_processes(&host_id, boot_id);
    let (mut services, svc_stage, svc_gaps) = collect_services();
    let (mut flows, net_stage, net_gaps) = collect_network_flows(observed_at_unix_ms);

    gaps.extend(svc_gaps);
    gaps.extend(net_gaps);

    link_flows_and_services(&processes, &mut flows, &mut services);

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    EndpointSnapshot {
        schema_version: SENTINEL_SCHEMA_VERSION.to_string(),
        snapshot_id: format!("snap-{observed_at_unix_ms}-{}", std::process::id()),
        observed_at_unix_ms,
        duration_ms,
        processes,
        services,
        flows,
        stages: vec![proc_stage, svc_stage, net_stage],
        gaps,
    }
}

/// Inspeciona sob demanda um processo específico pelo PID: anexa `ArtifactRef` (SHA-256, tamanho,
/// assinatura Authenticode via `WinVerifyTrust` e flag `disk_modified_after_start`) e suas conexões.
pub fn inspect_pid(pid: u32) -> Result<(ProcessRecord, Vec<NetworkFlow>), String> {
    let snapshot = capture_snapshot();
    let mut proc = snapshot
        .processes
        .into_iter()
        .find(|p| p.key.pid == pid)
        .ok_or_else(|| format!("processo PID {pid} não encontrado no snapshot atual"))?;

    if proc.image_path.is_some() {
        match inspect_process_artifact(&proc) {
            Ok(artifact) => proc.artifact = Some(artifact),
            Err(e) => proc.gaps.push(e),
        }
    }

    let flows: Vec<NetworkFlow> = snapshot
        .flows
        .into_iter()
        .filter(|f| f.pid == pid)
        .collect();
    Ok((proc, flows))
}

/// Encaminha sob demanda o executável em disco associado ao `pid` para o Binary Inspector
/// (`scan_paths_with_tools`), sem executar o arquivo, e vincula o `scan_id` ao `ArtifactRef`.
pub fn scan_pid_with(
    pid: u32,
    budget: Budget,
    isolation: &Isolation,
    engines: &Engines,
    tools: Option<&ToolSet>,
) -> Result<(ProcessRecord, ScanReport), String> {
    let (mut proc, _) = inspect_pid(pid)?;
    let locator = proc.image_path.clone().ok_or_else(|| {
        format!(
            "PID {pid} ({}) não expõe caminho de executável legível para análise",
            proc.name
        )
    })?;
    let path = Path::new(&locator);
    if !path.is_file() {
        return Err(format!(
            "executável do PID {pid} não encontrado em disco: {}",
            path.display()
        ));
    }

    let mut report = scan_paths_with_tools(&[path], budget, isolation, engines, tools);
    if let Some(art) = &mut proc.artifact {
        art.scanner_result_id = Some(report.scan_id.clone());
        if art.disk_modified_after_start
            && let Some(top) = report.subjects.first_mut()
        {
            top.gaps.push(
                "arquivo em disco foi modificado após o horário de criação do processo em execução"
                    .into(),
            );
        }
    }
    Ok((proc, report))
}
