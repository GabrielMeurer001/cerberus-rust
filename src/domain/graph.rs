//! Projeção do relatório canônico para CLI e desktop.
use super::contract::{Assessment, ScanReport};
use serde::Serialize;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphNode {
    pub id: String,
    pub subject_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    pub kind: &'static str,
    pub label: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Relation {
    pub id: String,
    pub from: String,
    pub to: String,
    pub label: &'static str,
    pub origin: String,
}

#[derive(Debug, PartialEq, Eq, Serialize, Default)]
pub struct ReportGraph {
    pub nodes: Vec<GraphNode>,
    pub relations: Vec<Relation>,
}

impl ReportGraph {
    fn link(&mut self, from: String, to: String, label: &'static str, origin: String) {
        self.relations.push(Relation {
            id: format!("{}:{from}{to}", from.len()),
            from,
            to,
            label,
            origin,
        });
    }

    /// Aplica página ou snapshot; devolve `false` quando uma lacuna exige recarregar o snapshot.
    pub fn apply(&mut self, cursor: &mut usize, page: GraphPage) -> bool {
        if page.snapshot {
            *self = page.graph;
            *cursor = page.seq;
            return true;
        }
        if page.seq <= *cursor {
            return true;
        }
        if page.seq != *cursor + 1 {
            return false;
        }
        self.nodes.extend(page.graph.nodes);
        self.relations.extend(page.graph.relations);
        *cursor = page.seq;
        true
    }
}

pub fn project(report: &ScanReport) -> ReportGraph {
    let mut graph = ReportGraph::default();
    for s in &report.subjects {
        let id = format!("subject:{}", s.subject_id);
        if let Some(parent) = &s.parent_id {
            graph.link(
                format!("subject:{parent}"),
                id.clone(),
                "contém",
                "leitor de contêiner".into(),
            );
        }
        graph.nodes.push(GraphNode {
            id,
            subject_id: s.subject_id.clone(),
            evidence_id: None,
            kind: if s.parent_id.is_some() {
                "object"
            } else {
                "file"
            },
            label: s
                .locator
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(&s.locator)
                .into(),
        });
    }
    for e in &report.evidence {
        let id = format!("evidence:{}", e.evidence_id);
        graph.link(
            id.clone(),
            format!("subject:{}", e.subject_id),
            "observado em",
            format!("{} · v{}", e.origin, e.origin_version),
        );
        graph.nodes.push(GraphNode {
            id,
            subject_id: e.subject_id.clone(),
            evidence_id: Some(e.evidence_id.clone()),
            kind: "evidence",
            label: e.origin.clone(),
        });
    }
    for f in &report.findings {
        let id = format!("finding:{}", f.finding_id);
        for evidence in &f.evidence_refs {
            graph.link(
                format!("evidence:{evidence}"),
                id.clone(),
                "sustenta",
                f.policy_version.clone(),
            );
        }
        let label = match f.assessment {
            Assessment::ThreatIdentified => "Ameaça identificada",
            Assessment::Suspicious => "Suspeito",
            Assessment::NoEvidenceDetected => "Ausência de evidências detectadas",
            Assessment::Inconclusive => "Inconclusiva",
        };
        graph.nodes.push(GraphNode {
            id,
            subject_id: f.subject_id.clone(),
            evidence_id: None,
            kind: "finding",
            label: label.into(),
        });
    }
    graph
}

/// O histórico insere um relatório imutável por análise. A ordem técnica v1
/// publica primeiro os nós e depois as relações, em lotes reproduzíveis.
const PAGE_SIZE: usize = 256;

/// Calculado sem materializar o grafo no caminho de gravação.
pub fn watermark(r: &ScanReport) -> usize {
    let nodes = r.subjects.len() + r.evidence.len() + r.findings.len();
    let relations = r.subjects.iter().filter(|s| s.parent_id.is_some()).count()
        + r.evidence.len()
        + r.findings
            .iter()
            .map(|f| f.evidence_refs.len())
            .sum::<usize>();
    (nodes + relations).div_ceil(PAGE_SIZE).max(1)
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct GraphPage {
    pub version: u8,
    pub scan_id: String,
    pub seq: usize,
    pub watermark: usize,
    pub snapshot: bool,
    #[serde(flatten)]
    pub graph: ReportGraph,
}

pub fn replay(report: &ScanReport, after: Option<usize>) -> GraphPage {
    let mut graph = project(report);
    let nodes = graph.nodes.len();
    let watermark = (nodes + graph.relations.len()).div_ceil(PAGE_SIZE).max(1);
    let snapshot = after.is_none_or(|seq| seq > watermark);
    let seq = if let Some(cursor) = after.filter(|_| !snapshot) {
        let start = cursor * PAGE_SIZE;
        let end = start.saturating_add(PAGE_SIZE);
        graph.nodes = graph
            .nodes
            .into_iter()
            .skip(start)
            .take(PAGE_SIZE)
            .collect();
        graph.relations = graph
            .relations
            .into_iter()
            .skip(start.saturating_sub(nodes))
            .take(end.saturating_sub(nodes).min(PAGE_SIZE))
            .collect();
        (cursor + 1).min(watermark)
    } else {
        watermark
    };
    GraphPage {
        version: 1,
        scan_id: report.scan_id.clone(),
        seq,
        watermark,
        snapshot,
        graph,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_graph_preserves_provenance() {
        let mut report: ScanReport = serde_json::from_str(include_str!(
            "../../frontend/tests/fixtures/cli-report.json"
        ))
        .unwrap();
        report.evidence.push(super::super::contract::Evidence {
            evidence_id: "e-s0-1".into(),
            subject_id: "s0/1".into(),
            origin: "yara-x:regras@c565bb032a2d".into(),
            origin_version: "1".into(),
            category: super::super::contract::EvidenceCategory::Observation,
            description: "regra sintética".into(),
            indicator: None,
        });
        report.findings[2].evidence_refs.push("e-s0-1".into());
        let graph = project(&report);
        assert_eq!(
            graph.nodes.len(),
            report.subjects.len() + report.evidence.len() + report.findings.len()
        );
        let mut large = report.clone();
        for i in 0..400 {
            large.subjects.push(super::super::contract::Subject::new(
                format!("extra-{i}"),
                None,
                "benigno",
            ));
        }
        let snapshot = replay(&large, None);
        let mut rebuilt = ReportGraph::default();
        let mut cursor = 0;
        for seq in 0..snapshot.watermark {
            let page = replay(&large, Some(seq));
            assert_eq!(page.seq, seq + 1);
            assert!(rebuilt.apply(&mut cursor, page));
            // Duplicata do mesmo lote é idempotente.
            assert!(rebuilt.apply(&mut cursor, replay(&large, Some(seq))));
        }
        assert_eq!(cursor, snapshot.watermark);
        assert_eq!(
            serde_json::to_value(&rebuilt).unwrap(),
            serde_json::to_value(&snapshot.graph).unwrap()
        );
        // Reordenação ou lacuna recusa o delta fora de sequência e ressincroniza pelo snapshot.
        let mut resynced = ReportGraph::default();
        let mut resync_cursor = 0;
        assert!(!resynced.apply(&mut resync_cursor, replay(&large, Some(1))));
        assert!(resynced.apply(
            &mut resync_cursor,
            replay(&large, Some(snapshot.watermark + 5))
        ));
        assert_eq!(
            serde_json::to_value(&resynced).unwrap(),
            serde_json::to_value(&snapshot.graph).unwrap()
        );
        assert_eq!(snapshot.watermark, watermark(&large));
        assert!(graph.relations.iter().any(|e| e.label == "contém"));
        assert!(graph.relations.iter().any(|e| e.label == "observado em"));
        assert!(graph.relations.iter().any(|e| e.label == "sustenta"));
        for edge in graph.relations {
            assert!(graph.nodes.iter().any(|n| n.id == edge.from));
            assert!(graph.nodes.iter().any(|n| n.id == edge.to));
            if edge.label == "observado em" {
                assert!(edge.from.starts_with("evidence:") && edge.to.starts_with("subject:"));
            }
        }
    }
}
