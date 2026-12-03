//! Alvo de fuzzing da fronteira worker → núcleo: saída arbitrária do worker. Falha = pânico ou
//! resposta aceita fora da árvore do pedido ou com identidade do topo alterada.
#![no_main]

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::Subject;
use cerberus::parsers::check_tree;
use cerberus::worker::parse_response;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let budget = Budget {
        max_entries: 64,
        ..Budget::default()
    };
    let mut sent = Subject::new("s0", None, "f");
    sent.sha256 = Some("ab".repeat(32));
    if let Ok(accepted) = parse_response(&sent, data, &budget, Some("yara-x:regras@000000000000"), true) {
        let root = &accepted.subjects[0];
        assert!(check_tree(&accepted, &budget).is_ok(), "árvore inválida aceita");
        assert_eq!(root.sha256, sent.sha256, "hash do topo veio do worker");
        assert!(
            accepted.subjects.iter().skip(1).all(|s| s.locator.starts_with("f!/")),
            "localizador fora do pedido aceito"
        );
    }
});
