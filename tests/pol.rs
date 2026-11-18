//! Área POL — política de classificação. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md

use cerberus::domain::contract::*;
use cerberus::domain::policy::assess;

fn subject(status: ReadStatus) -> Subject {
    Subject {
        subject_id: "s0".into(),
        parent_id: None,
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

#[test]
fn t_pol_01_classificacao_respeita_cobertura() {
    let engine = vec!["motor-sintetico".to_string()];
    let other_subject = Evidence {
        evidence_id: "e-outro".into(),
        subject_id: "s9".into(),
        origin: "x".into(),
        origin_version: "1".into(),
        category: EvidenceCategory::Observation,
        description: "pertence a outro objeto".into(),
    };
    let cases: [(&str, ReadStatus, &[String], Assessment); 3] = [
        (
            "leitura-parcial",
            ReadStatus::Partial,
            &engine,
            Assessment::Inconclusive,
        ),
        (
            "completo-sem-motor",
            ReadStatus::Complete,
            &[],
            Assessment::Inconclusive,
        ),
        (
            "completo-com-motor",
            ReadStatus::Complete,
            &engine,
            Assessment::NoEvidenceDetected,
        ),
    ];
    for (name, status, engines, expected) in cases {
        let finding = assess(
            &subject(status),
            engines,
            std::slice::from_ref(&other_subject),
        );
        assert_eq!(finding.assessment, expected, "T-POL-01/{name}");
        assert!(!finding.reason.is_empty(), "T-POL-01/{name}: motivo vazio");
        assert!(
            finding.evidence_refs.is_empty(),
            "T-POL-01/{name}: evidência de outro objeto referenciada"
        );
    }
}
