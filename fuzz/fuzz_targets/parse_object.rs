//! Alvo de fuzzing do parser: bytes arbitrários pelo mesmo caminho do worker (formato, PE, ZIP
//! aninhado), com orçamento pequeno. Falha = pânico ou invariante violada.
#![no_main]

use cerberus::domain::budget::{Budget, Collected, Expansion};
use cerberus::domain::contract::Subject;
use cerberus::parsers::{analyze_object, check_parser_invariants};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let budget = Budget {
        max_parse_bytes: 1024 * 1024,
        max_expanded_bytes: 4 * 1024 * 1024,
        max_entries: 64,
        max_depth: 3,
        ..Budget::default()
    };
    let mut out = Collected::default();
    analyze_object(
        Subject::new("s0", None, "f"),
        "f",
        data,
        0,
        &budget,
        &mut Expansion::default(),
        &mut out,
    );
    if let Err(why) = check_parser_invariants(&out, &budget) {
        panic!("invariante violada: {why}");
    }
});
