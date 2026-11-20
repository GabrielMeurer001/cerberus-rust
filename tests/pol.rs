//! Área POL — política de classificação. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md

use cerberus::domain::contract::*;
use cerberus::domain::policy::{
    FEW_IMPORTS, MlSignal, VALIDATED_ML, assess, deep_analysis_trigger, propagate_to_containers,
};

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
        scanned_by: vec![],
        stages: vec![],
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
    let odd = evidence("e-padrao", "s0", Some(Indicator::SuspiciousPattern));
    let rule_bad = evidence("e-regra", "s0", Some(Indicator::MaliciousPattern));
    let packing = evidence("e-upx", "s0", Some(Indicator::PackingPattern));
    let signed = evidence("e-assinatura", "s0", Some(Indicator::ValidSignature));
    // (caso, leitura, motores, evidências, avaliação esperada, referências esperadas)
    type Case<'a> = (
        &'a str,
        ReadStatus,
        &'a [String],
        Vec<Evidence>,
        Assessment,
        usize,
    );
    let cases: [Case; 15] = [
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
        (
            "regra-sem-veredito-e-suspeita",
            ReadStatus::Complete,
            &full_plan,
            vec![odd.clone()],
            Assessment::Suspicious,
            1,
        ),
        (
            "regra-maliciosa-com-leitura-parcial",
            ReadStatus::Partial,
            &full_plan,
            vec![rule_bad.clone()],
            Assessment::ThreatIdentified,
            1,
        ),
        // O sinal mais forte decide; os dois ficam referenciados.
        (
            "ameaca-prevalece-sobre-suspeita",
            ReadStatus::Complete,
            &full_plan,
            vec![odd.clone(), rule_bad.clone()],
            Assessment::ThreatIdentified,
            2,
        ),
        // Empacotamento: suspeito sem assinatura, contexto com assinatura válida (ADR-012).
        (
            "empacotamento-sem-assinatura-e-suspeito",
            ReadStatus::Complete,
            &full_plan,
            vec![packing.clone()],
            Assessment::Suspicious,
            1,
        ),
        (
            "empacotamento-assinado-vira-contexto",
            ReadStatus::Complete,
            &full_plan,
            vec![packing.clone(), signed.clone()],
            Assessment::NoEvidenceDetected,
            2,
        ),
        (
            "assinatura-nao-rebaixa-regra-maliciosa",
            ReadStatus::Complete,
            &full_plan,
            vec![rule_bad, signed.clone()],
            Assessment::ThreatIdentified,
            2,
        ),
        (
            "assinatura-nao-rebaixa-padrao-suspeito",
            ReadStatus::Complete,
            &full_plan,
            vec![odd, signed.clone()],
            Assessment::Suspicious,
            2,
        ),
        (
            "assinatura-de-outro-objeto-nao-vale",
            ReadStatus::Complete,
            &full_plan,
            vec![
                packing,
                evidence("e-ass-s9", "s9", Some(Indicator::ValidSignature)),
            ],
            Assessment::Suspicious,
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
    // (caso, objetos com indicador, avaliações esperadas na ordem da árvore)
    type Case<'a> = (&'a str, Vec<(&'a str, Indicator)>, [Assessment; 5]);
    use Assessment::{Inconclusive as I, Suspicious as S, ThreatIdentified as T};
    let bad = Indicator::KnownMalicious;
    let odd = Indicator::SuspiciousPattern;
    let cases: [Case; 5] = [
        (
            "neto-contamina-pai-e-avo",
            vec![("s0/0/0", bad)],
            [T, T, T, I, I],
        ),
        (
            "filho-nao-contamina-irmao",
            vec![("s0/1", bad)],
            [T, I, I, T, I],
        ),
        (
            "topo-nao-contamina-outro-arquivo",
            vec![("s1", bad)],
            [I, I, I, I, T],
        ),
        (
            "suspeito-propaga-como-suspeito",
            vec![("s0/0/0", odd)],
            [S, S, S, I, I],
        ),
        // Suspeita num ramo não rebaixa a ameaça que veio de outro ramo.
        (
            "suspeito-nao-rebaixa-ameaca",
            vec![("s0/1", bad), ("s0/0/0", odd)],
            [T, S, S, T, I],
        ),
    ];
    for (name, flagged, expected) in cases {
        let evidence: Vec<Evidence> = flagged
            .iter()
            .map(|(id, indicator)| evidence("e-mal", id, Some(*indicator)))
            .collect();
        let mut findings: Vec<Finding> = tree
            .iter()
            .map(|s| assess(s, &engines, &evidence))
            .collect();
        propagate_to_containers(&tree, &mut findings);
        let got: Vec<Assessment> = findings.iter().map(|f| f.assessment).collect();
        assert_eq!(got, expected, "T-POL-02/{name}");
        for (s, f) in tree.iter().zip(&findings) {
            if f.assessment != I {
                assert!(
                    f.evidence_refs.contains(&"e-mal".to_string()),
                    "T-POL-02/{name}: {} sem referência à evidência",
                    s.subject_id
                );
            }
        }
    }
}

#[test]
fn t_pol_03_score_do_classificador_nao_decide_em_shadow() {
    let plan = vec!["hash-list:l@1".to_string(), "yara-x:regras@1".to_string()];
    let ml = evidence("e-ml", "s0", Some(Indicator::MlScore));
    let bad = evidence("e-bad", "s0", Some(Indicator::MaliciousPattern));
    // (caso, status, motores, evidências, avaliação esperada)
    type Case<'a> = (&'a str, ReadStatus, &'a [String], Vec<Evidence>, Assessment);
    let cases: [Case; 4] = [
        (
            "score sozinho com plano mínimo",
            ReadStatus::Complete,
            &plan,
            vec![ml.clone()],
            Assessment::NoEvidenceDetected,
        ),
        (
            "score sem motores",
            ReadStatus::Complete,
            &[],
            vec![ml.clone()],
            Assessment::Inconclusive,
        ),
        (
            "score com leitura parcial",
            ReadStatus::Partial,
            &plan,
            vec![ml.clone()],
            Assessment::Inconclusive,
        ),
        (
            "score não rebaixa regra maliciosa",
            ReadStatus::Complete,
            &plan,
            vec![ml, bad],
            Assessment::ThreatIdentified,
        ),
    ];
    for (name, status, engines, ev, want) in cases {
        let finding = assess(&subject(status), engines, &ev);
        assert_eq!(finding.assessment, want, "T-POL-03: {name}");
        assert!(
            finding.evidence_refs.contains(&"e-ml".to_string()),
            "T-POL-03: {name}: score fora das referências"
        );
    }
}

#[test]
fn t_pol_05_modelo_validado_decide_ate_suspeito_so_em_dll_dotnet() {
    let plan = vec!["hash-list:l@1".to_string(), "yara-x:regras@1".to_string()];
    let pe = |dotnet: bool, dll: bool| {
        let mut s = subject(ReadStatus::Complete);
        s.pe = Some(PeInfo {
            is_dotnet: dotnet,
            is_dll: dll,
            ..PeInfo::default()
        });
        s
    };
    let ml = |indicator: Indicator, origin: &str| Evidence {
        origin: origin.into(),
        category: EvidenceCategory::Inference,
        ..evidence("e-ml", "s0", Some(indicator))
    };
    let validated = VALIDATED_ML[0];
    let retrained = "lightgbm:ember2024-dotnet-lgbm@000000000000";
    let bad = evidence("e-bad", "s0", Some(Indicator::MaliciousPattern));
    // (caso, objeto, evidências, avaliação esperada)
    let cases: [(&str, Subject, Vec<Evidence>, Assessment); 7] = [
        (
            "DLL .NET acima do limiar no booster validado",
            pe(true, true),
            vec![ml(Indicator::MlAboveThreshold, validated)],
            Assessment::Suspicious,
        ),
        (
            "DLL .NET abaixo do limiar",
            pe(true, true),
            vec![ml(Indicator::MlScore, validated)],
            Assessment::NoEvidenceDetected,
        ),
        (
            "executável .NET fica em shadow",
            pe(true, false),
            vec![ml(Indicator::MlAboveThreshold, validated)],
            Assessment::NoEvidenceDetected,
        ),
        (
            "DLL nativa fica em shadow",
            pe(false, true),
            vec![ml(Indicator::MlAboveThreshold, validated)],
            Assessment::NoEvidenceDetected,
        ),
        (
            "booster com outro SHA-256 fica em shadow",
            pe(true, true),
            vec![ml(Indicator::MlAboveThreshold, retrained)],
            Assessment::NoEvidenceDetected,
        ),
        (
            "PE não lido fica em shadow",
            subject(ReadStatus::Complete),
            vec![ml(Indicator::MlAboveThreshold, validated)],
            Assessment::NoEvidenceDetected,
        ),
        (
            "nunca passa de suspeito nem rebaixa regra maliciosa",
            pe(true, true),
            vec![ml(Indicator::MlAboveThreshold, validated), bad],
            Assessment::ThreatIdentified,
        ),
    ];
    for (name, s, ev, want) in cases {
        let finding = assess(&s, &plan, &ev);
        assert_eq!(finding.assessment, want, "T-POL-05: {name}");
        assert!(
            finding.evidence_refs.contains(&"e-ml".to_string()),
            "T-POL-05: {name}: score fora das referências"
        );
    }
}

#[test]
fn t_pol_04_roteador_so_aprofunda_com_gatilho() {
    // PE nativo comum: imports suficientes, leitura completa, sem anomalia.
    let plain_pe = |status: ReadStatus| {
        let mut s = subject(status);
        s.pe = Some(PeInfo {
            is_64: true,
            imports: vec![ImportedLibrary {
                dll: "kernel32.dll".into(),
                functions: (0..=FEW_IMPORTS).map(|i| format!("F{i}")).collect(),
            }],
            ..PeInfo::default()
        });
        s
    };
    let with_pe = |edit: fn(&mut PeInfo)| {
        let mut s = plain_pe(ReadStatus::Complete);
        edit(s.pe.as_mut().unwrap());
        s
    };
    let mut not_pe = plain_pe(ReadStatus::Complete);
    not_pe.format = Format::Zip;
    let packing = vec![evidence("e1", "s0", Some(Indicator::PackingPattern))];
    let other_subject = vec![evidence("e1", "s9", Some(Indicator::PackingPattern))];
    let none: Vec<Evidence> = Vec::new();

    // (caso, objeto, evidências, sinal do ML, motivo esperado)
    type Case<'a> = (&'a str, Subject, &'a [Evidence], MlSignal, Option<&'a str>);
    let cases: Vec<Case> = vec![
        (
            "pe-comum-sem-gatilho",
            plain_pe(ReadStatus::Complete),
            &none,
            MlSignal::Below,
            None,
        ),
        (
            "pe-comum-sem-modelo",
            plain_pe(ReadStatus::Complete),
            &none,
            MlSignal::Absent,
            None,
        ),
        (
            "regra-de-empacotamento",
            plain_pe(ReadStatus::Complete),
            &packing,
            MlSignal::Below,
            Some("regra de empacotamento"),
        ),
        (
            "empacotamento-de-outro-objeto-nao-conta",
            plain_pe(ReadStatus::Complete),
            &other_subject,
            MlSignal::Below,
            None,
        ),
        (
            "ml-na-faixa-de-revisao",
            plain_pe(ReadStatus::Complete),
            &none,
            MlSignal::Review,
            Some("classificador na faixa de revisão"),
        ),
        (
            "ml-acima-do-limiar",
            plain_pe(ReadStatus::Complete),
            &none,
            MlSignal::Above,
            Some("classificador acima do limiar"),
        ),
        (
            "ml-absteve-se-nao-aciona",
            plain_pe(ReadStatus::Complete),
            &none,
            MlSignal::Abstained,
            None,
        ),
        (
            "entropia-alta-em-secao-executavel",
            with_pe(|pe| {
                pe.anomalies = vec![PeAnomaly::HighEntropySection];
                pe.sections = vec![SectionInfo {
                    name: "UPX1".into(),
                    characteristics: IMAGE_SCN_MEM_EXECUTE,
                    entropy_milli: Some(7_900),
                    ..SectionInfo::default()
                }];
            }),
            &none,
            MlSignal::Below,
            Some("anomalia estrutural"),
        ),
        (
            "entropia-alta-so-em-recurso-nao-aciona",
            with_pe(|pe| {
                pe.anomalies = vec![PeAnomaly::HighEntropySection];
                pe.sections = vec![SectionInfo {
                    name: ".rsrc".into(),
                    characteristics: 0x4000_0040,
                    entropy_milli: Some(7_500),
                    ..SectionInfo::default()
                }];
            }),
            &none,
            MlSignal::Below,
            None,
        ),
        (
            "secao-gravavel-e-executavel",
            with_pe(|pe| pe.anomalies = vec![PeAnomaly::WritableExecutableSection]),
            &none,
            MlSignal::Below,
            Some("anomalia estrutural"),
        ),
        (
            "overlay-sozinho-nao-aciona",
            with_pe(|pe| pe.anomalies = vec![PeAnomaly::OverlayPresent]),
            &none,
            MlSignal::Below,
            None,
        ),
        (
            "poucos-imports",
            with_pe(|pe| pe.imports.clear()),
            &none,
            MlSignal::Below,
            Some("poucos imports"),
        ),
        (
            "dotnet-com-poucos-imports-nao-aciona",
            with_pe(|pe| {
                pe.imports.clear();
                pe.is_dotnet = true;
            }),
            &none,
            MlSignal::Below,
            None,
        ),
        (
            "leitura-incompleta",
            plain_pe(ReadStatus::Partial),
            &none,
            MlSignal::Below,
            Some("leitura incompleta"),
        ),
        (
            "nao-pe-nunca-aciona",
            not_pe,
            &packing,
            MlSignal::Above,
            None,
        ),
        (
            "empacotamento-vem-antes-do-ml",
            plain_pe(ReadStatus::Complete),
            &packing,
            MlSignal::Above,
            Some("regra de empacotamento"),
        ),
    ];
    for (name, subject, evidence, ml, expected) in cases {
        assert_eq!(
            deep_analysis_trigger(&subject, evidence, ml),
            expected,
            "T-POL-04/{name}"
        );
    }
}
