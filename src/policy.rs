//! Política de classificação em Rust (ADR-001, ADR-004). Classificação e cobertura são eixos independentes.

use crate::contract::{Assessment, Evidence, Finding, ReadStatus, Subject};

pub const POLICY_VERSION: &str = "0.1.0";

/// Avalia um objeto. Sem motor de detecção aplicado ou com leitura incompleta, não há base para
/// afirmar ausência de evidências: o resultado é inconclusivo e o motivo fica explícito.
pub fn assess(subject: &Subject, engines_applied: &[String], evidence: &[Evidence]) -> Finding {
    let refs: Vec<String> = evidence
        .iter()
        .filter(|e| e.subject_id == subject.subject_id)
        .map(|e| e.evidence_id.clone())
        .collect();

    let (assessment, reason) = if subject.read_status != ReadStatus::Complete {
        (
            Assessment::Inconclusive,
            format!(
                "leitura {:?}: cobertura incompleta e nenhuma evidência forte",
                subject.read_status
            ),
        )
    } else if engines_applied.is_empty() {
        (
            Assessment::Inconclusive,
            "nenhum motor de detecção aplicado ao objeto".to_string(),
        )
    } else {
        (
            Assessment::NoEvidenceDetected,
            format!(
                "plano mínimo satisfeito com motores: {}",
                engines_applied.join(", ")
            ),
        )
    };

    Finding {
        finding_id: format!("finding-{}", subject.subject_id),
        subject_id: subject.subject_id.clone(),
        policy_version: POLICY_VERSION.to_string(),
        assessment,
        engines_applied: engines_applied.to_vec(),
        evidence_refs: refs,
        reason,
    }
}
