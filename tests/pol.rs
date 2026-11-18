//! Área POL — política de classificação. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md

use cerberus::domain::contract::*;
use cerberus::domain::policy::{assess, propagate_threats};

fn subject_with(id: &str, parent: Option<&str>, status: ReadStatus) -> Subject {
    Subject {
        subject_id: id.into(),
        parent_id: parent.map(Into::into),
        locator: "x".into(),
        size: Some(1),
        sha256: None,
        format: Format::Pe,
        read_status: status,
        bytes_read: 1,
        gaps: vec![],
        pe: None,
        worker: None,
    }
}

fn subject(status: ReadStatus) -> Subject {
    subject_with("s0", None, status)
}

fn evidence(id: &str, subject: &str, indicator: Option<Indicator>) -> Evidence {
    Evidence {
        evidence_id: id.into(),
        subject_id: subject.into(),
        origin: "x".into(),
        origin_version: "1".into(),
        category: EvidenceCategory::Observation,
        description: "observação sintética".into(),
        indicator,
    }
}

#[test]
fn t_pol_01_classificacao_respeita_cobertura() {
    let hash_only = vec!["hash-list:lista@1".to_string()];
    let full_plan = vec![
        "hash-list:lista@1".to_string(),
        "yara-x:regras@1".to_string(),
    ];
    let other = evidence("e-outro", "s9", Some(Indicator::KnownMalicious));
    let bad = evidence("e-mal", "s0", Some(Indicator::KnownMalicious));
    let good = evidence("e-bom", "s0", Some(Indicator::KnownBenign));
    // (caso, leitura, motores, evidências, avaliação esperada, referências esperadas)
    type Case<'a> = (
        &'a str,
        ReadStatus,
        &'a [String],
        Vec<Evidence>,
        Assessment,
        usize,
    );
    let cases: [Case; 7] = [
        (
            "leitura-parcial",
            ReadStatus::Partial,
            &full_plan,
            vec![other.clone()],
            Assessment::Inconclusive,
            0,
        ),
        (
            "completo-sem-motor",
            ReadStatus::Complete,
            &[],
            vec![other.clone()],
            Assessment::Inconclusive,
            0,
        ),
        (
            "so-hash-plano-incompleto",
            ReadStatus::Complete,
            &hash_only,
            vec![other.clone()],
            Assessment::Inconclusive,
            0,
        ),
        (
            "plano-minimo-completo",
            ReadStatus::Complete,
            &full_plan,
            vec![other],
            Assessment::NoEvidenceDetected,
            0,
        ),
        (
            "hash-malicioso",
            ReadStatus::Complete,
            &hash_only,
            vec![bad.clone()],
            Assessment::ThreatIdentified,
            1,
        ),
        // Achado forte continua visível com leitura parcial (ADR-004).
        (
            "hash-malicioso-com-leitura-parcial",
            ReadStatus::Partial,
            &hash_only,
            vec![bad],
            Assessment::ThreatIdentified,
            1,
        ),
        // Conhecido benigno é contexto: não substitui o plano mínimo.
        (
            "hash-benigno-e-contexto",
            ReadStatus::Complete,
            &hash_only,
            vec![good],
            Assessment::Inconclusive,
            1,
        ),
    ];
    for (name, status, engines, evidence, expected, refs) in cases {
        let finding = assess(&subject(status), engines, &evidence);
        assert_eq!(
            finding.assessment, expected,
            "T-POL-01/{name}: {}",
            finding.reason
        );
        assert!(!finding.reason.is_empty(), "T-POL-01/{name}: motivo vazio");
        assert_eq!(
            finding.evidence_refs.len(),
            refs,
            "T-POL-01/{name}: referências"
        );
    }
}

#[test]
fn t_pol_02_ameaca_interna_propaga_aos_conteineres() {
    let tree = vec![
        subject_with("s0", None, ReadStatus::Complete),
        subject_with("s0/0", Some("s0"), ReadStatus::Complete),
        subject_with("s0/0/0", Some("s0/0"), ReadStatus::Complete),
        subject_with("s0/1", Some("s0"), ReadStatus::Complete),
        subject_with("s1", None, ReadStatus::Complete),
    ];
    let engines = vec!["hash-list:lista@1".to_string()];
    // (caso, objeto com hash malicioso, avaliações esperadas na ordem da árvore)
    type Case<'a> = (&'a str, &'a str, [Assessment; 5]);
    use Assessment::{Inconclusive as I, ThreatIdentified as T};
    let cases: [Case; 3] = [
        ("neto-contamina-pai-e-avo", "s0/0/0", [T, T, T, I, I]),
        ("filho-nao-contamina-irmao", "s0/1", [T, I, I, T, I]),
        ("topo-nao-contamina-outro-arquivo", "s1", [I, I, I, I, T]),
    ];
    for (name, bad_id, expected) in cases {
        let evidence = vec![evidence("e-mal", bad_id, Some(Indicator::KnownMalicious))];
        let mut findings: Vec<Finding> = tree
            .iter()
            .map(|s| assess(s, &engines, &evidence))
            .collect();
        propagate_threats(&tree, &mut findings);
        let got: Vec<Assessment> = findings.iter().map(|f| f.assessment).collect();
        assert_eq!(got, expected, "T-POL-02/{name}");
        for (s, f) in tree.iter().zip(&findings) {
            if f.assessment == T {
                assert!(
                    f.evidence_refs.contains(&"e-mal".to_string()),
                    "T-POL-02/{name}: {} sem referência à evidência",
                    s.subject_id
                );
            }
        }
    }
}
