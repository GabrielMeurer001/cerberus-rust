//! Política de classificação em Rust (ADR-001, ADR-004). Classificação e cobertura são eixos independentes.

use std::collections::HashMap;

use super::contract::{Assessment, Evidence, Finding, Indicator, ReadStatus, Subject};

/// 0.5.0: `ml_score` do classificador estático é registrado e nunca decide (shadow, ADR-015).
pub const POLICY_VERSION: &str = "0.5.0";

/// Motores que, juntos, formam o plano mínimo para afirmar "ausência de evidências detectadas"
/// (ADR-004). Lista de hashes sozinha é fraca demais: um arquivo novo nunca está nela.
pub const MINIMAL_PLAN: [&str; 2] = ["hash-list", "yara-x"];

/// Nome do motor sem fonte e versão (`hash-list:lista@1` → `hash-list`).
fn engine_kind(engine: &str) -> &str {
    engine.split(':').next().unwrap_or(engine)
}

/// Avalia um objeto. Indicador malicioso (hash ou regra) vale mesmo com leitura parcial; padrão
/// suspeito idem. Sem eles, só há "ausência de evidências" com leitura completa e plano mínimo
/// aplicado; senão, inconclusivo.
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

    let coverage = if subject.read_status == ReadStatus::Complete {
        String::new()
    } else {
        format!(
            "; leitura {:?}, outras lacunas permanecem",
            subject.read_status
        )
    };
    let with = |wanted: &[Indicator]| {
        own.iter()
            .find(|e| e.indicator.is_some_and(|i| wanted.contains(&i)))
    };
    // Empacotamento em executável com assinatura válida é prática comum de editores legítimos:
    // vira contexto. Padrão malicioso e suspeito comum nunca são rebaixados (ADR-012).
    let signed = with(&[Indicator::ValidSignature]).is_some();
    let packing = with(&[Indicator::PackingPattern]);
    let (assessment, reason) = if let Some(bad) =
        with(&[Indicator::KnownMalicious, Indicator::MaliciousPattern])
    {
        (
            Assessment::ThreatIdentified,
            format!("{}{coverage}", bad.description),
        )
    } else if let Some(odd) = with(&[Indicator::SuspiciousPattern]).or(packing.filter(|_| !signed))
    {
        (
            Assessment::Suspicious,
            format!("{}{coverage}", odd.description),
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
        let note = if packing.is_some() {
            "; empacotamento tratado como contexto: assinatura válida"
        } else {
            ""
        };
        (
            Assessment::NoEvidenceDetected,
            format!(
                "plano mínimo satisfeito com motores: {}{note}",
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

fn severity(a: Assessment) -> u8 {
    match a {
        Assessment::ThreatIdentified => 2,
        Assessment::Suspicious => 1,
        _ => 0,
    }
}

/// Um contêiner que entrega um objeto suspeito ou uma ameaça recebe pelo menos a mesma avaliação,
/// apontando o objeto interno e suas evidências. `findings` está na mesma ordem de `subjects`.
pub fn propagate_to_containers(subjects: &[Subject], findings: &mut [Finding]) {
    let index: HashMap<&str, usize> = subjects
        .iter()
        .enumerate()
        .map(|(i, s)| (s.subject_id.as_str(), i))
        .collect();
    let flagged: Vec<usize> = (0..findings.len())
        .filter(|&i| severity(findings[i].assessment) > 0)
        .collect();
    for child in flagged {
        let assessment = findings[child].assessment;
        let refs = findings[child].evidence_refs.clone();
        let child_id = subjects[child].subject_id.clone();
        let label = if assessment == Assessment::ThreatIdentified {
            "identificado como ameaça"
        } else {
            "suspeito"
        };
        let mut parent = subjects[child].parent_id.as_deref();
        while let Some(&p) = parent.and_then(|id| index.get(id)) {
            let finding = &mut findings[p];
            if severity(finding.assessment) < severity(assessment) {
                finding.assessment = assessment;
                finding.reason = format!("contém objeto {label}: {child_id}");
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
