//! Quarentena real (ADR-022): o que entra automaticamente e o registro de cada item. Puro: quem
//! decide o que vai para a quarentena é esta regra em Rust, nunca a interface nem o banco (ADR-001).

use serde::{Deserialize, Serialize};

use super::contract::{Assessment, ScanReport};

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    /// No cofre, fora do lugar original.
    Isolated,
    /// Devolvido ao caminho original, com o SHA-256 conferido.
    Restored,
    /// Apagado definitivamente do cofre, a pedido.
    Deleted,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct QuarantineRecord {
    pub item_id: String,
    pub sha256: String,
    pub original_path: String,
    pub size: u64,
    pub scan_id: String,
    pub reason: String,
    pub status: QuarantineStatus,
    pub quarantined_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

/// Arquivo que a quarentena automática deve mover: caminho, SHA-256 da análise e motivo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub path: String,
    pub sha256: String,
    pub reason: String,
}

/// Arquivos selecionados (objetos de topo) com "ameaça identificada", inclusive contêiner que
/// contém ameaça (a política já propaga para cima). Suspeito, inconclusivo e objeto interno ficam
/// onde estão: um objeto dentro de um ZIP não sai sozinho, só o arquivo inteiro.
pub fn auto_targets(report: &ScanReport) -> Vec<Target> {
    report
        .subjects
        .iter()
        .filter(|s| s.parent_id.is_none())
        .filter_map(|s| {
            let finding = report
                .findings
                .iter()
                .find(|f| f.subject_id == s.subject_id)?;
            let sha256 = s.sha256.clone()?;
            (finding.assessment == Assessment::ThreatIdentified).then(|| Target {
                path: s.locator.clone(),
                sha256,
                reason: finding.reason.clone(),
            })
        })
        .collect()
}
