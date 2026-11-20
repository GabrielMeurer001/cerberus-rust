//! Política de classificação em Rust (ADR-001, ADR-004). Classificação e cobertura são eixos independentes.

use std::collections::HashMap;

use super::contract::{
    Assessment, Evidence, Finding, Format, HIGH_ENTROPY_MILLI, IMAGE_SCN_MEM_EXECUTE, Indicator,
    PeAnomaly, ReadStatus, Subject,
};

/// 0.5.0: `ml_score` do classificador estático é registrado e nunca decide (shadow, ADR-015).
/// 0.6.0: roteador do perfil inteligente (ADR-018); escolhe etapas, nunca muda a avaliação.
/// 0.7.0: o modelo .NET validado no `GAME-01` decide até suspeito em DLL .NET (ADR-015).
pub const POLICY_VERSION: &str = "0.7.0";

/// Boosters que podem decidir, cada um travado pelo SHA-256 que passou no `GAME-01` (EXP-09,
/// rodada 2). Retreino muda o hash e volta ao shadow até nova validação.
pub const VALIDATED_ML: [&str; 1] = ["lightgbm:ember2024-dotnet-lgbm@023ec91b8a42"];

/// O score deste booster decide para este objeto? Só em DLL .NET: mods são DLLs .NET, e o
/// recorte teve 0 FP em 26.487 DLLs (3.173 pacotes de mods); o único FP .NET foi um executável.
pub fn ml_decides(subject: &Subject, origin: &str) -> bool {
    VALIDATED_ML.contains(&origin)
        && subject
            .pe
            .as_ref()
            .is_some_and(|pe| pe.is_dotnet && pe.is_dll)
}

/// Total de funções importadas até o qual um PE nativo conta como "poucos imports": típico de
/// executável empacotado, que resolve o resto em tempo de execução.
pub const FEW_IMPORTS: usize = 2;

/// O que o classificador estático disse sobre o objeto, para o roteador.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlSignal {
    /// Nenhum modelo carregado.
    Absent,
    /// O modelo se absteve (fora do domínio ou sem vetor). Não é gatilho: no EXP-08, todo PE de
    /// 32 bits se abstém, e o perfil inteligente ficava tão caro quanto o completo.
    Abstained,
    Below,
    /// Score na faixa de revisão do manifesto, abaixo do limiar operacional.
    Review,
    Above,
}

/// Motivo pelo qual o perfil inteligente aprofunda a análise do objeto, ou `None` (ADR-018).
/// Os gatilhos só escolhem etapas caras; a avaliação continua sendo a de `assess`.
pub fn deep_analysis_trigger(
    subject: &Subject,
    evidence: &[Evidence],
    ml: MlSignal,
) -> Option<&'static str> {
    if subject.format != Format::Pe {
        return None;
    }
    let packing = evidence.iter().any(|e| {
        e.subject_id == subject.subject_id && e.indicator == Some(Indicator::PackingPattern)
    });
    let pe = subject.pe.as_ref();
    // Entropia alta só em seção executável: em `.rsrc` é o normal de ícones comprimidos (EXP-08).
    let anomaly = pe.is_some_and(|pe| {
        pe.anomalies.iter().any(|a| {
            matches!(
                a,
                PeAnomaly::WritableExecutableSection | PeAnomaly::EntryOutsideSections
            )
        }) || pe.sections.iter().any(|s| {
            s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
                && s.entropy_milli.is_some_and(|e| e > HIGH_ENTROPY_MILLI)
        })
    });
    let few_imports = pe.is_some_and(|pe| {
        !pe.is_dotnet && pe.imports.iter().map(|l| l.functions.len()).sum::<usize>() <= FEW_IMPORTS
    });
    [
        (packing, "regra de empacotamento"),
        (ml == MlSignal::Above, "classificador acima do limiar"),
        (ml == MlSignal::Review, "classificador na faixa de revisão"),
        (anomaly, "anomalia estrutural"),
        (few_imports, "poucos imports"),
        (
            subject.read_status != ReadStatus::Complete,
            "leitura incompleta",
        ),
    ]
    .into_iter()
    .find_map(|(hit, why)| hit.then_some(why))
}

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
    let ml = own.iter().find(|e| {
        e.indicator == Some(Indicator::MlAboveThreshold) && ml_decides(subject, &e.origin)
    });
    let (assessment, reason) =
        if let Some(bad) = with(&[Indicator::KnownMalicious, Indicator::MaliciousPattern]) {
            (
                Assessment::ThreatIdentified,
                format!("{}{coverage}", bad.description),
            )
        } else if let Some(odd) = with(&[Indicator::SuspiciousPattern])
            .or(packing.filter(|_| !signed))
            .or(ml)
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
