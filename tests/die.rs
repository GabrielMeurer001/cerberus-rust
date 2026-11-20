//! Área DIE — leitura da saída JSON do Detect It Easy (ADR-016). Catálogo:
//! docs/06-Qualidade/Catalogo-de-Testes.md. Fixtures: JSON montado aqui no formato do
//! `diec -j` 4.0.0 observado no EXP-08.

use cerberus::parsers::die::{MAX_DETECTIONS, MAX_FIELD_CHARS, parse};

#[test]
fn t_die_01_saida_do_die_validada_antes_de_virar_evidencia() {
    let typical = br#"{"detects":[{"filetype":"PE64","parentfilepart":"Header","values":[
        {"info":"","name":"Microsoft Linker","string":"Linker: Microsoft Linker(14.38.33145)","type":"Linker","version":"14.38.33145"},
        {"info":"LTCG/C","name":"Microsoft Visual C/C++","string":"x","type":"Compiler","version":"19.38.33145"}]}]}"#;
    let many = format!(
        r#"{{"detects":[{{"values":[{}]}}]}}"#,
        vec![r#"{"type":"Packer","name":"X"}"#; MAX_DETECTIONS + 1].join(",")
    );
    let long_name = "A".repeat(MAX_FIELD_CHARS + 50);
    let control = format!(
        r#"{{"detects":[{{"values":[{{"type":"Packer","name":"UPX\u0007\n{long_name}"}}]}}]}}"#
    );
    // (caso, saída, quantas detecções, primeira descrição esperada; None = recusada)
    type Case = (&'static str, Vec<u8>, Option<(usize, String)>);
    let cases: Vec<Case> = vec![
        (
            "saida-tipica",
            typical.to_vec(),
            Some((2, "Linker: Microsoft Linker(14.38.33145)".into())),
        ),
        ("sem-deteccao", br#"{"detects":[]}"#.to_vec(), Some((0, String::new()))),
        (
            "campo-desconhecido-ignorado",
            br#"{"detects":[{"values":[{"type":"Installer","name":"Inno Setup","novo":1}]}],"extra":true}"#.to_vec(),
            Some((1, "Installer: Inno Setup".into())),
        ),
        (
            "nome-vazio-descartado",
            br#"{"detects":[{"values":[{"type":"Packer","name":""}]}]}"#.to_vec(),
            Some((0, String::new())),
        ),
        (
            "controle-removido-e-campo-cortado",
            control.into_bytes(),
            Some((1, format!("Packer: UPX{}", "A".repeat(MAX_FIELD_CHARS - 3)))),
        ),
        ("sem-detects", br#"{"outra":[]}"#.to_vec(), None),
        ("json-truncado", br#"{"detects":[{"values":["#.to_vec(), None),
        ("deteccoes-demais", many.into_bytes(), None),
    ];
    for (name, stdout, expected) in cases {
        let got = parse(&stdout);
        match expected {
            None => assert!(
                got.is_err(),
                "T-DIE-01/{name}: deveria recusar, obtido {got:?}"
            ),
            Some((count, first)) => {
                let got = got.unwrap_or_else(|e| panic!("T-DIE-01/{name}: {e}"));
                assert_eq!(got.len(), count, "T-DIE-01/{name}: quantidade");
                if let Some(d) = got.first() {
                    assert_eq!(d.describe(), first, "T-DIE-01/{name}: descrição");
                }
            }
        }
    }
}
