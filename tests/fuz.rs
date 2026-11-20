//! Área FUZ — mutação determinística e invariantes. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! Versão curta e reproduzível do fuzzing guiado (`fuzz/`), roda no CI estável. Uma falha imprime
//! caso, iteração e semente para reproduzir. Entradas derivadas de fixtures sintéticas inertes.

mod common;

use cerberus::domain::budget::{Budget, Collected, Expansion};
use cerberus::domain::contract::Subject;
use cerberus::parsers::{analyze_object, check_parser_invariants, check_tree};
use cerberus::worker::parse_response;
use common::{DEFLATED, STORED, minimal_pe64, zip_of};
use serde_json::Value;

/// xorshift64*: determinístico e sem dependência.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const INTERESTING: [u32; 7] = [0, 1, 0x7F, 0xFFFF, 0x7FFF_FFFF, 0xFFFF_FFFF, 0x8000_0000];

/// Uma a quatro mutações: troca de bytes, campo com valor-limite, truncamento ou duplicação.
fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut b = seed.to_vec();
    for _ in 0..=rng.below(4) {
        if b.is_empty() {
            b.push(0);
        }
        match rng.below(4) {
            0 => {
                let i = rng.below(b.len());
                b[i] ^= 1 << rng.below(8);
            }
            1 if b.len() >= 4 => {
                let i = rng.below(b.len() - 3);
                let v = INTERESTING[rng.below(INTERESTING.len())];
                b[i..i + 4].copy_from_slice(&v.to_le_bytes());
            }
            2 => b.truncate(rng.below(b.len() + 1)),
            _ => {
                let start = rng.below(b.len());
                let end = (start + rng.below(64)).min(b.len());
                let chunk = b[start..end].to_vec();
                let at = rng.below(b.len() + 1);
                b.splice(at..at, chunk);
            }
        }
    }
    b
}

fn small_budget() -> Budget {
    Budget {
        max_parse_bytes: 1024 * 1024,
        max_expanded_bytes: 4 * 1024 * 1024,
        max_entries: 64,
        max_depth: 3,
        ..Budget::default()
    }
}

fn analyze(bytes: &[u8], budget: &Budget) -> Collected {
    let mut out = Collected::default();
    // RAR mutado passa pelo UnRAR de verdade, como no worker (ADR-013).
    let mut rar = cerberus::rar::UnrarExtractor::new(std::env::temp_dir());
    analyze_object(
        Subject::new("s0", None, "t.bin"),
        "t.bin",
        bytes,
        0,
        budget,
        &mut Expansion {
            rar: Some(&mut rar),
            ..Expansion::default()
        },
        &mut out,
    );
    out
}

#[test]
fn t_fuz_01_parser_mantem_invariantes_sob_mutacao() {
    let pe = minimal_pe64();
    let inner = zip_of(&[("a.txt", b"texto inerte", STORED)]);
    let budget = small_budget();
    // (caso, semente do formato, iterações)
    let cases: [(&str, Vec<u8>, u64); 7] = [
        ("pe-minimo", pe.clone(), 3000),
        ("zip-com-pe", zip_of(&[("m/tool.exe", &pe, DEFLATED)]), 2000),
        (
            "zip-aninhado",
            zip_of(&[("inner.zip", &inner, STORED)]),
            2000,
        ),
        (
            "zip-varias-entradas",
            zip_of(&[
                ("1.txt", b"um", STORED),
                ("2.txt", b"dois", DEFLATED),
                ("3.zip", &inner, DEFLATED),
            ]),
            2000,
        ),
        ("bytes-vazios", Vec::new(), 200),
        // Versão determinística, em todo `cargo test`; o libFuzzer guiado fica em fuzz/ (T-FUZ-03).
        (
            "7z-com-pe",
            common::seven_zip(&[("a.txt", b"texto inerte"), ("m/tool.exe", &pe)]),
            2000,
        ),
        (
            "rar-com-pe",
            common::rar5(&[("a.txt", b"texto inerte"), ("m\\tool.exe", &pe)]),
            1000,
        ),
    ];
    for (name, seed, iterations) in cases {
        let mut rng = Rng(0x00C0_FFEE ^ seed.len() as u64);
        for i in 0..iterations {
            let state = rng.0;
            let input = mutate(&mut rng, &seed);
            let out = analyze(&input, &budget);
            if let Err(why) = check_parser_invariants(&out, &budget) {
                panic!("T-FUZ-01/{name}: iteração {i}, rng {state:#x}: {why}");
            }
            serde_json::to_string(&out)
                .unwrap_or_else(|e| panic!("T-FUZ-01/{name}: iteração {i}: não serializa: {e}"));
        }
    }
}

#[test]
fn t_fuz_02_resposta_do_worker_so_aceita_arvore_do_pedido() {
    let pe = minimal_pe64();
    let inner = zip_of(&[("a.txt", b"texto inerte", STORED)]);
    let bytes = zip_of(&[("inner.zip", &inner, STORED), ("tool.exe", &pe, DEFLATED)]);
    let budget = small_budget();
    let mut sent = Subject::new("s0", None, "t.bin");
    sent.sha256 = Some("ab".repeat(32));
    sent.size = Some(bytes.len() as u64);
    sent.bytes_read = bytes.len() as u64;
    let valid = serde_json::to_vec(&analyze(&bytes, &budget)).unwrap();
    assert!(
        parse_response(&sent, &valid, &budget, None, false).is_ok(),
        "T-FUZ-02: resposta legítima recusada"
    );

    // Adulterações dirigidas: todas precisam ser recusadas.
    let forged = |f: &dyn Fn(&mut Value)| {
        let mut v: Value = serde_json::from_slice(&valid).unwrap();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    };
    let directed: [(&str, Vec<u8>); 10] = [
        (
            "topo-trocado",
            forged(&|v| v["subjects"][0]["subject_id"] = "s9".into()),
        ),
        (
            "filho-fora-do-topo",
            forged(&|v| v["subjects"][1]["subject_id"] = "s9/0".into()),
        ),
        (
            "pai-desconhecido",
            forged(&|v| v["subjects"][2]["parent_id"] = "s0/77".into()),
        ),
        (
            "locator-fora",
            forged(&|v| v["subjects"][1]["locator"] = "C:/outro".into()),
        ),
        (
            "lacuna-oculta",
            forged(&|v| {
                v["subjects"][1]["read_status"] = "partial".into();
                v["subjects"][1]["gaps"] = Value::Array(vec![]);
            }),
        ),
        (
            "evidencia-orfa",
            forged(&|v| {
                v["evidence"] = serde_json::json!([{
                    "evidence_id": "e", "subject_id": "s7", "origin": "x",
                    "origin_version": "1", "category": "observation", "description": "x"
                }])
            }),
        ),
        // Sem regras enviadas, o worker não pode alegar que aplicou um motor.
        (
            "motor-forjado",
            forged(&|v| {
                v["subjects"][1]["scanned_by"] = serde_json::json!(["yara-x:regras@forjado"])
            }),
        ),
        // Indicador de hash é exclusivo do núcleo.
        (
            "indicador-de-hash-forjado",
            forged(&|v| {
                v["evidence"] = serde_json::json!([{
                    "evidence_id": "e", "subject_id": "s0", "origin": "hash-list:x",
                    "origin_version": "1", "category": "observation", "description": "x",
                    "indicator": "known_benign"
                }])
            }),
        ),
        // Assinatura válida rebaixa empacotamento: só o núcleo verifica (ADR-012).
        (
            "assinatura-forjada",
            forged(&|v| {
                v["evidence"] = serde_json::json!([{
                    "evidence_id": "e", "subject_id": "s0", "origin": "authenticode:wintrust",
                    "origin_version": "wintrust", "category": "observation", "description": "x",
                    "indicator": "valid_signature"
                }])
            }),
        ),
        // Estágio é registrado só pelo núcleo (ADR-017).
        (
            "estagio-forjado",
            forged(&|v| {
                v["subjects"][0]["stages"] =
                    serde_json::json!([{ "stage": "ml", "status": "completed" }])
            }),
        ),
    ];
    for (name, response) in directed {
        assert!(
            parse_response(&sent, &response, &budget, None, false).is_err(),
            "T-FUZ-02/{name}: adulteração aceita"
        );
    }

    // Mutação aleatória do JSON: nunca entra em pânico e, se aceita, respeita a árvore e o topo.
    let mut rng = Rng(0x5EED_CAFE);
    for i in 0..3000 {
        let state = rng.0;
        let response = mutate(&mut rng, &valid);
        if let Ok(accepted) = parse_response(&sent, &response, &budget, None, false) {
            let root = &accepted.subjects[0];
            let ok = check_tree(&accepted, &budget).is_ok()
                && root.sha256 == sent.sha256
                && root.locator == sent.locator
                && accepted
                    .subjects
                    .iter()
                    .skip(1)
                    .all(|s| s.locator.starts_with("t.bin!/"));
            assert!(ok, "T-FUZ-02/json-mutado: iteração {i}, rng {state:#x}");
        }
    }
}
