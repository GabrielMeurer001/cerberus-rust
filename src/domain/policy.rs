//! Política de classificação em Rust (ADR-001, ADR-004). Classificação e cobertura são eixos independentes.

use std::collections::HashMap;

use super::contract::{Assessment, Evidence, Finding, Indicator, ReadStatus, Subject};

pub const POLICY_VERSION: &str = "0.2.0";

/// Motores que, juntos, formam o plano mínimo para afirmar "ausência de evidências detectadas"
/// (ADR-004). Lista de hashes sozinha é fraca demais: um arquivo novo nunca está nela.
pub const MINIMAL_PLAN: [&str; 2] = ["hash-list", "yara-x"];

/// Nome do motor sem fonte e versão (`hash-list:lista@1` → `hash-list`).
fn engine_kind(engine: &str) -> &str {
    engine.split(':').next().unwrap_or(engine)
}

/// Avalia um objeto. Indicador malicioso forte vale mesmo com leitura parcial. Sem ele, só há
/// "ausência de evidências" com leitura completa e plano mínimo aplicado; senão, inconclusivo.
pub fn assess(subject: &Subject, engines_applied: &[String], evidence: &[Evidence]) -> Finding {
    let own: Vec<&Evidence> = evidence
        .iter()
        .filter(|e| e.subject_id == subject.subject_id)
        .collect();
    let missing: Vec<&str> = MINIMAL_PLAN
        .iter()
        .copied()
        .filter(|m| !engines_applied.iter().any(|e| engine_kind(e) == *m))
        .collect();

    let (assessment, reason) = if let Some(bad) = own
        .iter()
        .find(|e| e.indicator == Some(Indicator::KnownMalicious))
    {
        let coverage = if subject.read_status == ReadStatus::Complete {
            String::new()
        } else {
            format!(
                "; leitura {:?}, outras lacunas permanecem",
                subject.read_status
            )
        };
        (
            Assessment::ThreatIdentified,
            format!("{}{coverage}", bad.description),
        )
    } else if subject.read_status != ReadStatus::Complete {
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
    } else if !missing.is_empty() {
        (
            Assessment::Inconclusive,
            format!(
                "plano mínimo incompleto: falta {}; aplicado: {}",
                missing.join(", "),
                engines_applied.join(", ")
            ),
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
        evidence_refs: own.iter().map(|e| e.evidence_id.clone()).collect(),
        reason,
    }
}

/// Um contêiner que entrega uma ameaça é avaliado como ameaça, apontando o objeto interno.
/// `findings` está na mesma ordem de `subjects`.
pub fn propagate_threats(subjects: &[Subject], findings: &mut [Finding]) {
    let index: HashMap<&str, usize> = subjects
        .iter()
        .enumerate()
        .map(|(i, s)| (s.subject_id.as_str(), i))
        .collect();
    let threats: Vec<usize> = (0..findings.len())
        .filter(|&i| findings[i].assessment == Assessment::ThreatIdentified)
        .collect();
    for child in threats {
        let refs = findings[child].evidence_refs.clone();
        let child_id = subjects[child].subject_id.clone();
        let mut parent = subjects[child].parent_id.as_deref();
        while let Some(&p) = parent.and_then(|id| index.get(id)) {
            let finding = &mut findings[p];
            if finding.assessment != Assessment::ThreatIdentified {
                finding.assessment = Assessment::ThreatIdentified;
                finding.reason = format!("contém objeto identificado como ameaça: {child_id}");
            }
            for r in &refs {
                if !finding.evidence_refs.contains(r) {
                    finding.evidence_refs.push(r.clone());
                }
            }
            parent = subjects[p].parent_id.as_deref();
        }
    }
}
