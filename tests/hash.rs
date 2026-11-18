//! Área HASH — motor de lista de hashes. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! Listas e hashes sintéticos montados no teste.

use cerberus::domain::contract::{Indicator, Subject};
use cerberus::engines::hash::HashIndex;

const BAD: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
const GOOD: &str = "bb00000000000000000000000000000000000000000000000000000000000002";

fn list(name: &str, entries: &str) -> (String, Vec<u8>) {
    let json = format!(r#"{{"name":"{name}","version":"2026-11-18","entries":[{entries}]}}"#);
    (format!("{name}.json"), json.into_bytes())
}

fn entry(sha: &str, verdict: &str) -> String {
    format!(r#"{{"sha256":"{sha}","verdict":"{verdict}","note":"sintético"}}"#)
}

fn subject(id: &str, sha: Option<&str>) -> Subject {
    let mut s = Subject::new(id, None, id);
    s.sha256 = sha.map(Into::into);
    s
}

#[test]
fn t_hash_01_lista_valida_gera_evidencia_so_quando_bate() {
    let index = HashIndex::from_sources(&[
        list(
            "lista-a",
            &format!(
                "{},{}",
                entry(BAD, "known_malicious"),
                entry(GOOD, "known_benign")
            ),
        ),
        list(
            "lista-b",
            &entry(&BAD.to_ascii_uppercase(), "known_malicious"),
        ),
    ])
    .unwrap();
    assert_eq!(
        index.engine_ids(),
        [
            "hash-list:lista-a@2026-11-18",
            "hash-list:lista-b@2026-11-18"
        ],
        "T-HASH-01: identificação dos motores"
    );
    // (caso, hash do objeto, indicadores esperados na ordem das listas)
    type Case<'a> = (&'a str, Option<&'a str>, Vec<Indicator>);
    let cases: [Case; 5] = [
        (
            "malicioso-em-duas-listas",
            Some(BAD),
            vec![Indicator::KnownMalicious; 2],
        ),
        (
            "benigno-numa-lista",
            Some(GOOD),
            vec![Indicator::KnownBenign],
        ),
        (
            "hash-em-maiusculas-normalizado",
            Some(&BAD.to_ascii_uppercase()),
            vec![Indicator::KnownMalicious; 2],
        ),
        ("sem-correspondencia", Some(&"cc".repeat(32)), vec![]),
        ("objeto-sem-hash", None, vec![]),
    ];
    for (name, sha, expected) in cases {
        let found = index.apply(&[subject("s0", sha)]);
        let got: Vec<Indicator> = found.iter().filter_map(|e| e.indicator).collect();
        assert_eq!(got, expected, "T-HASH-01/{name}");
        for e in &found {
            assert!(
                e.origin.starts_with("hash-list:"),
                "T-HASH-01/{name}: origem"
            );
            assert!(
                e.description.contains("2026-11-18"),
                "T-HASH-01/{name}: versão"
            );
            assert_eq!(e.subject_id, "s0", "T-HASH-01/{name}: objeto");
        }
        let ids: std::collections::HashSet<&str> =
            found.iter().map(|e| e.evidence_id.as_str()).collect();
        assert_eq!(
            ids.len(),
            found.len(),
            "T-HASH-01/{name}: IDs de evidência únicos"
        );
    }
}

#[test]
fn t_hash_02_lista_invalida_e_recusada_inteira() {
    let valid = list("ok", &entry(BAD, "known_malicious"));
    // (caso, fonte inválida, trecho esperado na mensagem)
    type Case<'a> = (&'a str, (String, Vec<u8>), &'a str);
    let cases: [Case; 7] = [
        (
            "json-quebrado",
            ("x.json".into(), b"{".to_vec()),
            "JSON inválido",
        ),
        (
            "hash-curto",
            list("x", &entry("abc", "known_malicious")),
            "SHA-256",
        ),
        (
            "hash-nao-hex",
            list("x", &entry(&"zz".repeat(32), "known_malicious")),
            "SHA-256",
        ),
        (
            "veredito-desconhecido",
            list("x", &entry(BAD, "talvez")),
            "JSON inválido",
        ),
        (
            "hash-repetido-com-vereditos-opostos",
            list(
                "x",
                &format!(
                    "{},{}",
                    entry(BAD, "known_malicious"),
                    entry(BAD, "known_benign")
                ),
            ),
            "veredito diferente",
        ),
        (
            "nome-com-arroba",
            list("x@y", &entry(BAD, "known_malicious")),
            "name e version",
        ),
        (
            "campo-desconhecido",
            (
                "x.json".into(),
                br#"{"name":"x","version":"1","entries":[],"extra":1}"#.to_vec(),
            ),
            "JSON inválido",
        ),
    ];
    for (name, invalid, fragment) in cases {
        // A lista válida junto não salva a configuração: cobertura parcial seria enganosa.
        let result = HashIndex::from_sources(&[valid.clone(), invalid]);
        let Err(message) = result else {
            panic!("T-HASH-02/{name}: lista inválida aceita");
        };
        assert!(message.contains(fragment), "T-HASH-02/{name}: {message}");
    }
}
