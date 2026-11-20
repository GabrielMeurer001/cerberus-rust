//! Corpo compartilhado dos alvos de parser: bytes arbitrários pelo mesmo caminho do worker
//! (formato, PE, ZIP, 7z e RAR aninhados), com orçamento pequeno e o UnRAR de verdade, como em
//! `src/worker/mod.rs`. Falha = pânico ou invariante violada.

use std::path::PathBuf;
use std::sync::OnceLock;

use cerberus::domain::budget::{Budget, Collected, Expansion};
use cerberus::domain::contract::Subject;
use cerberus::parsers::{analyze_object, check_parser_invariants};
use cerberus::rar::UnrarExtractor;

/// Pasta de rascunho do UnRAR, que só lê de arquivo (ADR-013); faz o papel da pasta privada do worker.
fn scratch() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("cerberus-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("pasta de rascunho do fuzzing");
        dir
    })
}

pub fn run(data: &[u8]) {
    let budget = Budget {
        max_parse_bytes: 1024 * 1024,
        max_expanded_bytes: 4 * 1024 * 1024,
        max_entries: 64,
        max_depth: 3,
        ..Budget::default()
    };
    let mut rar = UnrarExtractor::new(scratch().clone());
    let mut out = Collected::default();
    analyze_object(
        Subject::new("s0", None, "f"),
        "f",
        data,
        0,
        &budget,
        &mut Expansion {
            rar: Some(&mut rar),
            ..Expansion::default()
        },
        &mut out,
    );
    if let Err(why) = check_parser_invariants(&out, &budget) {
        panic!("invariante violada: {why}");
    }
}
