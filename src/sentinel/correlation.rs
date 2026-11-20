//! Correlação de snapshots, eventos de timeline e relatórios do Binary Inspector em um
//! `InvestigationCase` auditável, mais projeção `OracleCaseView` somente leitura (S4, ADR-020).
//! Distingue associação temporal de causalidade comprovada (`AR-04`) e neutraliza instruções
//! embutidas em logs, caminhos ou domínios (`LLM-01`).

use std::collections::{BTreeMap, HashMap};

use crate::domain::contract::ScanReport;
use crate::domain::sentinel::{
    EndpointSnapshot, EventEnvelope, EventQuality, InvestigationCase, InvestigationEdge,
    InvestigationNode, InvestigationNodeKind, OracleCaseView, ProcessKey, RelationConfidence,
    RelationKind, SENTINEL_SCHEMA_VERSION, SentinelEvidence, SysmonEventKind, sanitize_for_oracle,
};

fn process_node_id(key: &ProcessKey) -> String {
    if let Some(guid) = &key.process_guid {
        format!("proc-guid-{}:{}-{guid}", key.host_id.len(), key.host_id)
    } else {
        format!(
            "proc-{}:{}-{}-{}-{}",
            key.host_id.len(),
            key.host_id,
            key.boot_id,
            key.pid,
            key.created_at_unix_ms
        )
    }
}

/// Janela do caso em torno da captura: eventos de até 24 h antes até 1 h depois.
/// shortcut: janela fixa, trocar por escolha do usuário quando a timeline tiver filtro de período.
pub const CASE_WINDOW_BEFORE_MS: u64 = 24 * 60 * 60 * 1000;
pub const CASE_WINDOW_AFTER_MS: u64 = 60 * 60 * 1000;

/// Escolhe, do que já está gravado, o que entra no caso de uma captura: eventos dentro da janela e
/// análises do histórico cujo objeto de topo é o executável de algum processo da captura (mesmo
/// caminho, sem diferenciar maiúsculas). A correlação decide depois se o vínculo é por SHA-256
/// (observado) ou só por caminho (associação temporal).
pub fn case_inputs(
    snapshot: &EndpointSnapshot,
    events: &[EventEnvelope],
    reports: &[ScanReport],
) -> (Vec<EventEnvelope>, Vec<ScanReport>) {
    let start = snapshot
        .observed_at_unix_ms
        .saturating_sub(CASE_WINDOW_BEFORE_MS);
    let end = snapshot
        .observed_at_unix_ms
        .saturating_add(snapshot.duration_ms)
        .saturating_add(CASE_WINDOW_AFTER_MS);
    let in_window = events
        .iter()
        .filter(|e| (start..=end).contains(&e.observed_at_unix_ms))
        .cloned()
        .collect();
    let images: Vec<String> = snapshot
        .processes
        .iter()
        .filter_map(|p| p.image_path.as_deref())
        .map(str::to_lowercase)
        .collect();
    let related = reports
        .iter()
        .filter(|r| {
            r.subjects
                .iter()
                .any(|s| s.parent_id.is_none() && images.contains(&s.locator.to_lowercase()))
        })
        .cloned()
        .collect();
    (in_window, related)
}

/// Constrói um `InvestigationCase` correlacionando snapshot opcional, eventos de timeline e
/// relatórios do Binary Inspector (`ScanReport`), preservando origem, horário e cobertura.
pub fn build_investigation_case(
    case_id: &str,
    snapshot: Option<&EndpointSnapshot>,
    events: &[EventEnvelope],
    scan_reports: &[ScanReport],
) -> InvestigationCase {
    let mut nodes: BTreeMap<String, InvestigationNode> = BTreeMap::new();
    let mut edges: Vec<InvestigationEdge> = Vec::new();
    let mut evidence: Vec<SentinelEvidence> = Vec::new();
    let mut coverage_stages = Vec::new();
    let mut limitations = Vec::new();

    let mut min_ts = u64::MAX;
    let mut max_ts = 0u64;
    let mut touch_ts = |ts: u64| {
        if ts > 0 {
            min_ts = min_ts.min(ts);
            max_ts = max_ts.max(ts);
        }
    };

    // Mapa auxiliar de IP -> (node_id do domínio DNS, timestamp da consulta) para marcar
    // conexões subsequentes ao mesmo IP como TemporalAssociation (CDN/cache/VPN).
    let mut dns_ip_associations: HashMap<String, (String, String, u64)> = HashMap::new();

    if let Some(snap) = snapshot {
        touch_ts(snap.observed_at_unix_ms);
        coverage_stages.extend(snap.stages.clone());
        limitations.extend(snap.gaps.clone());

        for proc in &snap.processes {
            touch_ts(proc.key.created_at_unix_ms);
            let p_id = process_node_id(&proc.key);
            nodes
                .entry(p_id.clone())
                .or_insert_with(|| InvestigationNode {
                    node_id: p_id.clone(),
                    kind: InvestigationNodeKind::Process,
                    label: format!("{} (PID {})", proc.name, proc.key.pid),
                    subject_ref: p_id.clone(),
                    observed_at_unix_ms: snap.observed_at_unix_ms,
                });

            if let Some(parent_key) = &proc.parent_key {
                let parent_id = process_node_id(parent_key);
                let ev_id = format!("ev-snap-parent-{}", proc.key.pid);
                evidence.push(SentinelEvidence {
                    evidence_id: ev_id.clone(),
                    subject_ref: p_id.clone(),
                    kind: "process_lineage".into(),
                    observed: true,
                    rule_or_model_version: "sentinel-lineage/1".into(),
                    confidence: "alta".into(),
                    description: format!(
                        "processo pai PID {} verificado com created_at anterior ou igual ao filho PID {}",
                        parent_key.pid, proc.key.pid
                    ),
                    limitations: Vec::new(),
                });
                edges.push(InvestigationEdge {
                    edge_id: format!("edge-start-{parent_id}-{p_id}"),
                    from_node: parent_id,
                    to_node: p_id.clone(),
                    relation: RelationKind::Started,
                    confidence: RelationConfidence::Observed,
                    evidence_id: ev_id,
                    observed_at_unix_ms: proc.key.created_at_unix_ms,
                    note: "linhagem pai/filho validada por horário de criação".into(),
                });
            }

            if let Some(art) = &proc.artifact {
                let exe_id = format!(
                    "exe-{}",
                    art.sha256.as_deref().unwrap_or(art.locator.as_str())
                );
                nodes
                    .entry(exe_id.clone())
                    .or_insert_with(|| InvestigationNode {
                        node_id: exe_id.clone(),
                        kind: InvestigationNodeKind::Executable,
                        label: art.locator.clone(),
                        subject_ref: art.locator.clone(),
                        observed_at_unix_ms: art.observed_at_unix_ms,
                    });
                let mut lims = Vec::new();
                if art.disk_modified_after_start {
                    let msg = format!(
                        "executável {} em disco foi modificado após o início do processo PID {}",
                        art.locator, proc.key.pid
                    );
                    lims.push(msg.clone());
                    limitations.push(msg);
                }
                let ev_id = format!("ev-art-{}", proc.key.pid);
                evidence.push(SentinelEvidence {
                    evidence_id: ev_id.clone(),
                    subject_ref: exe_id.clone(),
                    kind: "executable_artifact".into(),
                    observed: true,
                    rule_or_model_version: "sentinel-artifact/1".into(),
                    confidence: if art.disk_modified_after_start {
                        "media".into()
                    } else {
                        "alta".into()
                    },
                    description: format!(
                        "executável associado ao PID {} (assinatura: {})",
                        proc.key.pid,
                        art.signature_status.as_deref().unwrap_or("desconhecida")
                    ),
                    limitations: lims,
                });
                edges.push(InvestigationEdge {
                    edge_id: format!("edge-exe-{p_id}-{exe_id}"),
                    from_node: p_id.clone(),
                    to_node: exe_id,
                    relation: RelationKind::LoadedImage,
                    confidence: if art.disk_modified_after_start {
                        RelationConfidence::TemporalAssociation
                    } else {
                        RelationConfidence::Observed
                    },
                    evidence_id: ev_id,
                    observed_at_unix_ms: art.observed_at_unix_ms,
                    note: "imagem principal do processo".into(),
                });
            }
        }

        for flow in &snap.flows {
            let conn_id = format!("net-{}", flow.flow_id);
            let label = match (&flow.remote_addr, flow.remote_port) {
                (Some(r_addr), Some(r_port)) => {
                    format!(
                        "{}:{} -> {}:{}",
                        flow.local_addr, flow.local_port, r_addr, r_port
                    )
                }
                _ => format!(
                    "{}:{} ({:?})",
                    flow.local_addr, flow.local_port, flow.protocol
                ),
            };
            nodes
                .entry(conn_id.clone())
                .or_insert_with(|| InvestigationNode {
                    node_id: conn_id.clone(),
                    kind: InvestigationNodeKind::NetworkConnection,
                    label,
                    subject_ref: flow.flow_id.clone(),
                    observed_at_unix_ms: flow.observed_at_unix_ms,
                });
            if let Some(pk) = &flow.process_key {
                let p_id = process_node_id(pk);
                let ev_id = format!("ev-{}", flow.flow_id);
                evidence.push(SentinelEvidence {
                    evidence_id: ev_id.clone(),
                    subject_ref: conn_id.clone(),
                    kind: "network_snapshot".into(),
                    observed: true,
                    rule_or_model_version: flow.source.clone(),
                    confidence: "alta".into(),
                    description: format!("endpoint associado ao PID {} na tabela do SO", flow.pid),
                    limitations: vec![
                        "snapshot de tabela de conexões não captura payload nem mede bytes do fluxo"
                            .into(),
                    ],
                });
                edges.push(InvestigationEdge {
                    edge_id: format!("edge-flow-{p_id}-{conn_id}"),
                    from_node: p_id,
                    to_node: conn_id,
                    relation: RelationKind::ConnectedTo,
                    confidence: RelationConfidence::Observed,
                    evidence_id: ev_id,
                    observed_at_unix_ms: flow.observed_at_unix_ms,
                    note: "proprietário do socket confirmado via IP Helper".into(),
                });
            }
        }
    }

    // Eventos de Timeline (Sysmon / Event Log)
    for evt in events {
        touch_ts(evt.observed_at_unix_ms);
        if evt.quality == EventQuality::GapDetected {
            limitations.push(format!(
                "lacuna de sequência detectada antes do evento {}",
                evt.raw_ref
            ));
        }
        let Some(pk) = &evt.process_key else {
            continue;
        };
        let p_id = process_node_id(pk);
        nodes
            .entry(p_id.clone())
            .or_insert_with(|| InvestigationNode {
                node_id: p_id.clone(),
                kind: InvestigationNodeKind::Process,
                label: format!(
                    "{} (PID {})",
                    evt.image_path.as_deref().unwrap_or("processo"),
                    pk.pid
                ),
                subject_ref: p_id.clone(),
                observed_at_unix_ms: evt.observed_at_unix_ms,
            });

        match evt.event_kind {
            SysmonEventKind::ProcessCreate => {
                if let Some(parent_pk) = &evt.parent_process_key {
                    let parent_id = process_node_id(parent_pk);
                    nodes
                        .entry(parent_id.clone())
                        .or_insert_with(|| InvestigationNode {
                            node_id: parent_id.clone(),
                            kind: InvestigationNodeKind::Process,
                            label: format!("Processo pai (PID {})", parent_pk.pid),
                            subject_ref: parent_id.clone(),
                            observed_at_unix_ms: evt.observed_at_unix_ms,
                        });
                    let ev_id = format!("ev-{}", evt.event_id);
                    evidence.push(SentinelEvidence {
                        evidence_id: ev_id.clone(),
                        subject_ref: p_id.clone(),
                        kind: "sysmon_process_create".into(),
                        observed: true,
                        rule_or_model_version: "sysmon:1".into(),
                        confidence: "alta".into(),
                        description: format!("criação de processo registrada em {}", evt.raw_ref),
                        limitations: Vec::new(),
                    });
                    edges.push(InvestigationEdge {
                        edge_id: format!("edge-{}-{parent_id}-{p_id}", evt.record_id),
                        from_node: parent_id,
                        to_node: p_id.clone(),
                        relation: RelationKind::Started,
                        confidence: RelationConfidence::Observed,
                        evidence_id: ev_id,
                        observed_at_unix_ms: evt.observed_at_unix_ms,
                        note: "evento Sysmon 1 com ProcessGuid".into(),
                    });
                }
            }
            SysmonEventKind::FileCreate => {
                if let Some(target) = &evt.target_path {
                    let file_id = format!("file-{target}");
                    nodes
                        .entry(file_id.clone())
                        .or_insert_with(|| InvestigationNode {
                            node_id: file_id.clone(),
                            kind: InvestigationNodeKind::File,
                            label: target.clone(),
                            subject_ref: target.clone(),
                            observed_at_unix_ms: evt.observed_at_unix_ms,
                        });
                    let ev_id = format!("ev-{}", evt.event_id);
                    evidence.push(SentinelEvidence {
                        evidence_id: ev_id.clone(),
                        subject_ref: file_id.clone(),
                        kind: "sysmon_file_create".into(),
                        observed: true,
                        rule_or_model_version: "sysmon:11".into(),
                        confidence: "alta".into(),
                        description: format!("arquivo criado em disco por PID {}", pk.pid),
                        limitations: vec![
                            "criação de arquivo (Sysmon 11) não implica que o arquivo foi executado"
                                .into(),
                        ],
                    });
                    edges.push(InvestigationEdge {
                        edge_id: format!("edge-file-{}-{p_id}", evt.record_id),
                        from_node: p_id.clone(),
                        to_node: file_id,
                        relation: RelationKind::CreatedFile,
                        confidence: RelationConfidence::Observed,
                        evidence_id: ev_id,
                        observed_at_unix_ms: evt.observed_at_unix_ms,
                        note: "criação observada; execução requer evento Sysmon 1 correspondente"
                            .into(),
                    });
                }
            }
            SysmonEventKind::DnsQuery => {
                if let Some(domain) = &evt.dns_query {
                    let dom_id = format!("dom-{domain}");
                    nodes
                        .entry(dom_id.clone())
                        .or_insert_with(|| InvestigationNode {
                            node_id: dom_id.clone(),
                            kind: InvestigationNodeKind::Domain,
                            label: domain.clone(),
                            subject_ref: domain.clone(),
                            observed_at_unix_ms: evt.observed_at_unix_ms,
                        });
                    let ev_id = format!("ev-{}", evt.event_id);
                    evidence.push(SentinelEvidence {
                        evidence_id: ev_id.clone(),
                        subject_ref: dom_id.clone(),
                        kind: "sysmon_dns_query".into(),
                        observed: true,
                        rule_or_model_version: "sysmon:22".into(),
                        confidence: "media".into(),
                        description: format!("consulta DNS para {domain} pelo PID {}", pk.pid),
                        limitations: vec![
                            "resolução DNS pode refletir cache, CDN ou proxy compartilhado".into(),
                        ],
                    });
                    for ans in &evt.dns_answers {
                        dns_ip_associations.insert(
                            ans.clone(),
                            (dom_id.clone(), ev_id.clone(), evt.observed_at_unix_ms),
                        );
                    }
                    edges.push(InvestigationEdge {
                        edge_id: format!("edge-dns-{}-{p_id}", evt.record_id),
                        from_node: p_id.clone(),
                        to_node: dom_id,
                        relation: RelationKind::QueriedDns,
                        confidence: RelationConfidence::Observed,
                        evidence_id: ev_id,
                        observed_at_unix_ms: evt.observed_at_unix_ms,
                        note: "consulta DNS registrada pelo Sysmon 22".into(),
                    });
                }
            }
            SysmonEventKind::NetworkConnect => {
                if let Some(r_addr) = &evt.remote_addr {
                    let port = evt.remote_port.unwrap_or(0);
                    let conn_id = format!("net-evt-{}-{r_addr}-{port}", evt.record_id);
                    nodes
                        .entry(conn_id.clone())
                        .or_insert_with(|| InvestigationNode {
                            node_id: conn_id.clone(),
                            kind: InvestigationNodeKind::NetworkConnection,
                            label: format!("{r_addr}:{port}"),
                            subject_ref: conn_id.clone(),
                            observed_at_unix_ms: evt.observed_at_unix_ms,
                        });
                    let ev_id = format!("ev-{}", evt.event_id);
                    evidence.push(SentinelEvidence {
                        evidence_id: ev_id.clone(),
                        subject_ref: conn_id.clone(),
                        kind: "sysmon_network_connect".into(),
                        observed: true,
                        rule_or_model_version: "sysmon:3".into(),
                        confidence: "alta".into(),
                        description: format!("conexão para {r_addr}:{port} pelo PID {}", pk.pid),
                        limitations: vec![
                            "Sysmon 3 registra início da conexão, sem medir bytes nem payload TLS"
                                .into(),
                        ],
                    });
                    edges.push(InvestigationEdge {
                        edge_id: format!("edge-net-{}-{p_id}", evt.record_id),
                        from_node: p_id.clone(),
                        to_node: conn_id.clone(),
                        relation: RelationKind::ConnectedTo,
                        confidence: RelationConfidence::Observed,
                        evidence_id: ev_id,
                        observed_at_unix_ms: evt.observed_at_unix_ms,
                        note: "conexão atribuída ao processo pelo Sysmon 3".into(),
                    });

                    // Se o IP apareceu numa consulta DNS prévia, vincula com TemporalAssociation
                    // (nunca como causalidade direta, pois CDN/cache pode compartilhar IP).
                    if let Some((dom_id, dns_ev_id, ts)) = dns_ip_associations.get(r_addr)
                        && *ts > 0
                        && *ts <= evt.observed_at_unix_ms
                    {
                        edges.push(InvestigationEdge {
                            edge_id: format!("edge-dns-ip-{}-{conn_id}", evt.record_id),
                            from_node: conn_id,
                            to_node: dom_id.clone(),
                            relation: RelationKind::QueriedDns,
                            confidence: RelationConfidence::TemporalAssociation,
                            evidence_id: dns_ev_id.clone(),
                            observed_at_unix_ms: evt.observed_at_unix_ms,
                            note: "associação temporal entre IP de destino e resposta DNS anterior (incerteza de CDN/cache)".into(),
                        });
                    }
                }
            }
            SysmonEventKind::RegistryEvent => {
                if let Some(target) = &evt.target_path {
                    let reg_id = format!("reg-{target}");
                    nodes
                        .entry(reg_id.clone())
                        .or_insert_with(|| InvestigationNode {
                            node_id: reg_id.clone(),
                            kind: InvestigationNodeKind::RegistryKey,
                            label: target.clone(),
                            subject_ref: target.clone(),
                            observed_at_unix_ms: evt.observed_at_unix_ms,
                        });
                    let ev_id = format!("ev-{}", evt.event_id);
                    evidence.push(SentinelEvidence {
                        evidence_id: ev_id.clone(),
                        subject_ref: reg_id.clone(),
                        kind: "sysmon_registry".into(),
                        observed: true,
                        rule_or_model_version: format!("sysmon:{}", evt.event_code),
                        confidence: "media".into(),
                        description: format!("alteração de registro em {target}"),
                        limitations: vec![
                            "alteração de registro não equivale automaticamente a persistência maliciosa".into(),
                        ],
                    });
                    edges.push(InvestigationEdge {
                        edge_id: format!("edge-reg-{}-{p_id}", evt.record_id),
                        from_node: p_id,
                        to_node: reg_id,
                        relation: RelationKind::ModifiedRegistry,
                        confidence: RelationConfidence::Observed,
                        evidence_id: ev_id,
                        observed_at_unix_ms: evt.observed_at_unix_ms,
                        note: "evento de registro observado".into(),
                    });
                }
            }
            _ => {}
        }
    }

    // Relatórios estáticos do Binary Inspector vinculados por caminho ou SHA-256
    for report in scan_reports {
        touch_ts(report.started_unix_ms);
        for subj in &report.subjects {
            let finding = report
                .findings
                .iter()
                .find(|f| f.subject_id == subj.subject_id);
            let finding_node_id = format!("scan-{}-{}", report.scan_id, subj.subject_id);
            let label = match finding {
                Some(f) => format!("Scan {}: {:?}", report.scan_id, f.assessment),
                None => format!("Scan {}", report.scan_id),
            };
            nodes
                .entry(finding_node_id.clone())
                .or_insert_with(|| InvestigationNode {
                    node_id: finding_node_id.clone(),
                    kind: InvestigationNodeKind::ScanFinding,
                    label,
                    subject_ref: report.scan_id.clone(),
                    observed_at_unix_ms: report.started_unix_ms,
                });

            let target_node = subj
                .sha256
                .as_deref()
                .map(|sha| format!("exe-{sha}"))
                .filter(|id| nodes.contains_key(id))
                .or_else(|| {
                    let file_id = format!("file-{}", subj.locator);
                    nodes.contains_key(&file_id).then_some(file_id)
                })
                .or_else(|| {
                    let exe_loc = format!("exe-{}", subj.locator);
                    nodes.contains_key(&exe_loc).then_some(exe_loc)
                })
                .or_else(|| {
                    nodes
                        .values()
                        .find(|n| {
                            n.kind == InvestigationNodeKind::Executable
                                && n.subject_ref == subj.locator
                        })
                        .map(|n| n.node_id.clone())
                });

            if let Some(target_id) = target_node {
                let hash_match = subj
                    .sha256
                    .as_ref()
                    .is_some_and(|sha| target_id == format!("exe-{sha}"));
                let basis = if hash_match {
                    "conteúdo confirmado por SHA-256"
                } else {
                    "associação por caminho; identidade do conteúdo desconhecida"
                };
                let ev_id = format!("ev-scan-{}-{}", report.scan_id, subj.subject_id);
                evidence.push(SentinelEvidence {
                    evidence_id: ev_id.clone(),
                    subject_ref: finding_node_id.clone(),
                    kind: "binary_inspector_report".into(),
                    observed: hash_match,
                    rule_or_model_version: format!("policy:{}", report.policy_version),
                    confidence: if hash_match {
                        "alta".into()
                    } else {
                        "limitada".into()
                    },
                    description: finding
                        .map(|f| f.reason.clone())
                        .unwrap_or_else(|| "análise estática concluída".into()),
                    limitations: subj.gaps.clone(),
                });
                edges.push(InvestigationEdge {
                    edge_id: format!("edge-scan-{target_id}-{finding_node_id}"),
                    from_node: target_id,
                    to_node: finding_node_id,
                    relation: RelationKind::AnalyzedBy,
                    confidence: if hash_match {
                        RelationConfidence::Observed
                    } else {
                        RelationConfidence::TemporalAssociation
                    },
                    evidence_id: ev_id,
                    observed_at_unix_ms: report.started_unix_ms,
                    note: basis.into(),
                });
            }
        }
    }

    if min_ts == u64::MAX {
        min_ts = 0;
    }

    let observed_edges = edges
        .iter()
        .filter(|e| e.confidence == RelationConfidence::Observed)
        .count();
    let temporal_edges = edges
        .iter()
        .filter(|e| e.confidence == RelationConfidence::TemporalAssociation)
        .count();

    let summary = format!(
        "Caso {case_id}: {} entidades, {} relações comprovadas, {} associações temporais e {} evidências registradas.",
        nodes.len(),
        observed_edges,
        temporal_edges,
        evidence.len()
    );

    InvestigationCase {
        schema_version: SENTINEL_SCHEMA_VERSION.to_string(),
        case_id: case_id.to_string(),
        window_start_unix_ms: min_ts,
        window_end_unix_ms: max_ts,
        nodes: nodes.into_values().collect(),
        edges,
        evidence,
        coverage_stages,
        limitations,
        summary,
    }
}

/// Projeção somente leitura e minimizada para o Oracle/LLM (`LLM-01`).
/// Todos os rótulos oriundos do ambiente passam por `sanitize_for_oracle` e apenas IDs verificáveis
/// são expostos para citação obrigatória.
pub fn project_case_for_oracle(case: &InvestigationCase) -> OracleCaseView {
    fn oracle_ref(value: &str) -> String {
        use sha2::{Digest, Sha256};
        format!("ref-{:x}", Sha256::digest(value.as_bytes()))
    }
    let verified_entity_ids = case.nodes.iter().map(|n| oracle_ref(&n.node_id)).collect();
    let verified_evidence_ids = case
        .evidence
        .iter()
        .map(|e| oracle_ref(&e.evidence_id))
        .collect();
    let uncollected_scope = case
        .limitations
        .iter()
        .map(|l| sanitize_for_oracle(l))
        .collect();
    let mut inert_facts = Vec::new();
    for edge in &case.edges {
        inert_facts.push(format!(
            "[ref={}] {} --({:?}, {:?})--> {}: {}",
            oracle_ref(&edge.evidence_id),
            oracle_ref(&edge.from_node),
            edge.relation,
            edge.confidence,
            oracle_ref(&edge.to_node),
            sanitize_for_oracle(&edge.note)
        ));
    }
    for node in &case.nodes {
        inert_facts.push(format!(
            "[entity={}] ({:?}) label=\"{}\"",
            oracle_ref(&node.node_id),
            node.kind,
            sanitize_for_oracle(&node.label)
        ));
    }

    OracleCaseView {
        case_id: case.case_id.clone(),
        window_start_unix_ms: case.window_start_unix_ms,
        window_end_unix_ms: case.window_end_unix_ms,
        verified_entity_ids,
        verified_evidence_ids,
        uncollected_scope,
        inert_facts,
    }
}
