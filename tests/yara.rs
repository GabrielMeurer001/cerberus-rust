//! Área YARA — motor de regras YARA-X. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! Regras e conteúdos sintéticos e inertes montados no teste.

mod common;

use std::time::Duration;

use cerberus::domain::budget::{Budget, Collected, ContentScanner, Expansion};
use cerberus::domain::contract::{Indicator, Subject};
use cerberus::engines::yara::RuleSet;
use cerberus::parsers::analyze_object;
use common::{DEFLATED, STORED, zip_of};

const RULES: &str = r#"
rule texto_suspeito { strings: $a = "marcador-suspeito" condition: $a }
rule texto_malicioso { meta: cerberus = "malicious" strings: $a = "marcador-malicioso" condition: $a }
"#;

fn rules(sources: &[&str]) -> Result<RuleSet, String> {
    let owned: Vec<(String, String)> = sources
        .iter()
        .enumerate()
        .map(|(i, s)| (format!("regras-{i}.yar"), s.to_string()))
        .collect();
    RuleSet::compile(&owned)
}

fn analyze_with(set: &RuleSet, bytes: &[u8]) -> Collected {
    let mut scanner = set.scanner(Duration::from_secs(10));
    let mut out = Collected::default();
    let mut expansion = Expansion {
        scanner: Some(&mut scanner as &mut dyn ContentScanner),
        ..Expansion::default()
    };
    analyze_object(
        Subject::new("s0", None, "t.bin"),
        "t.bin",
        bytes,
        0,
        &Budget::default(),
        &mut expansion,
        &mut out,
    );
    out
}

#[test]
fn t_yara_01_regras_casam_por_objeto_com_veredito_dos_metadados() {
    let set = rules(&[RULES]).unwrap();
    let entries = |method| {
        zip_of(&[
            ("leia.txt", b"nada aqui", method),
            ("payload.txt", b"xx marcador-malicioso xx", method),
        ])
    };
    // (caso, conteúdo, indicadores esperados por objeto em ordem)
    type Case<'a> = (&'a str, Vec<u8>, Vec<(&'a str, Vec<Indicator>)>);
    let cases: [Case; 5] = [
        (
            "sem-correspondencia",
            b"texto comum".to_vec(),
            vec![("s0", vec![])],
        ),
        (
            "regra-sem-veredito-e-suspeita",
            b"..marcador-suspeito..".to_vec(),
            vec![("s0", vec![Indicator::SuspiciousPattern])],
        ),
        (
            "metadado-cerberus-malicious",
            b"marcador-malicioso".to_vec(),
            vec![("s0", vec![Indicator::MaliciousPattern])],
        ),
        // Comprimida, a string só aparece no conteúdo expandido da entrada.
        (
            "entrada-comprimida-examinada",
            entries(DEFLATED),
            vec![
                ("s0", vec![]),
                ("s0/0", vec![]),
                ("s0/1", vec![Indicator::MaliciousPattern]),
            ],
        ),
        // Armazenada sem compressão, a string também é visível nos bytes do próprio ZIP.
        (
            "entrada-armazenada-casa-no-zip-e-na-entrada",
            entries(STORED),
            vec![
                ("s0", vec![Indicator::MaliciousPattern]),
                ("s0/0", vec![]),
                ("s0/1", vec![Indicator::MaliciousPattern]),
            ],
        ),
    ];
    for (name, bytes, expected) in cases {
        let out = analyze_with(&set, &bytes);
        let got: Vec<(&str, Vec<Indicator>)> = out
            .subjects
            .iter()
            .map(|s| {
                let indicators = out
                    .evidence
                    .iter()
                    .filter(|e| e.subject_id == s.subject_id)
                    .filter_map(|e| e.indicator)
                    .collect();
                (s.subject_id.as_str(), indicators)
            })
            .collect();
        assert_eq!(got, expected, "T-YARA-01/{name}");
        for s in &out.subjects {
            assert_eq!(
                s.scanned_by,
                [set.engine_id().to_string()],
                "T-YARA-01/{name}: {} sem motor registrado",
                s.subject_id
            );
        }
    }
    // Identificador muda com o conteúdo das regras e é estável para o mesmo conteúdo.
    assert_eq!(
        set.engine_id(),
        rules(&[RULES]).unwrap().engine_id(),
        "T-YARA-01/id-estavel"
    );
    assert_ne!(
        set.engine_id(),
        rules(&[RULES, "rule outra { condition: false }"])
            .unwrap()
            .engine_id(),
        "T-YARA-01/id-muda-com-regras"
    );
}

#[test]
fn t_yara_02_regras_invalidas_recusadas_e_casamentos_limitados() {
    // (caso, fontes, trecho esperado no erro)
    let cases: [(&str, Vec<&str>, &str); 3] = [
        (
            "sintaxe-invalida",
            vec!["rule quebrada { condition: "],
            "regras-0.yar",
        ),
        (
            "modulo-inexistente",
            vec![r#"import "nao_existe" rule r { condition: true }"#],
            "regras-0.yar",
        ),
        // Uma fonte válida não salva a outra: conjunto parcial daria cobertura falsa.
        (
            "uma-valida-uma-invalida",
            vec![RULES, "rule x { condition: nada }"],
            "regras-1.yar",
        ),
    ];
    for (name, sources, fragment) in cases {
        let Err(message) = rules(&sources) else {
            panic!("T-YARA-02/{name}: regras inválidas aceitas");
        };
        assert!(message.contains(fragment), "T-YARA-02/{name}: {message}");
    }

    // Muitas regras casando no mesmo objeto não inundam o relatório.
    let many: String = (0..80)
        .map(|i| format!("rule r{i} {{ condition: true }}\n"))
        .collect();
    let out = analyze_with(&rules(&[&many]).unwrap(), b"qualquer");
    assert_eq!(
        out.evidence.len(),
        64,
        "T-YARA-02/casamentos-limitados-por-objeto"
    );
}
