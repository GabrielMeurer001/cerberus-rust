//! Área SZ — contêiner 7z (ADR-013). Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! Arquivos 7z sintéticos gerados no teste com o escritor do `sevenz-rust2`.

mod common;

use std::path::PathBuf;

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::{Format, ReadStatus};
use cerberus::parsers::check_parser_invariants;
use cerberus::scan::{Engines, Isolation, scan_paths_with};

#[test]
fn t_sz_01_7z_enumera_entradas_sob_orcamento() {
    let pe = common::minimal_pe64();
    let normal = common::seven_zip(&[("leia.txt", b"texto inerte"), ("bin/tool.exe", &pe)]);
    let zeros = vec![0u8; 64 * 1024];
    let small = Budget {
        max_parse_bytes: 1024,
        ..Budget::default()
    };
    let few = Budget {
        max_entries: 2,
        ..Budget::default()
    };
    let many: Vec<(String, Vec<u8>)> = (0..5)
        .map(|i| (format!("{i}.txt"), vec![b'a'; 10]))
        .collect();
    let many_refs: Vec<(&str, &[u8])> = many
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect();
    let mut truncated = normal.clone();
    truncated.truncate(normal.len() / 2);

    // (caso, bytes, orçamento, status do 7z, formatos dos filhos)
    type Case<'a> = (&'a str, Vec<u8>, Budget, ReadStatus, Vec<Format>);
    let cases: [Case; 6] = [
        (
            "7z-com-pe-e-texto",
            normal.clone(),
            Budget::default(),
            ReadStatus::Complete,
            vec![Format::Unknown, Format::Pe],
        ),
        (
            "7z-dentro-de-zip",
            common::zip_of(&[("mod.7z", &normal, common::STORED)]),
            Budget::default(),
            ReadStatus::Complete,
            vec![Format::SevenZip, Format::Unknown, Format::Pe],
        ),
        (
            "entrada-acima-do-orcamento",
            common::seven_zip(&[("zeros.bin", &zeros)]),
            small,
            ReadStatus::Partial,
            vec![Format::Unknown],
        ),
        (
            "entradas-acima-do-orcamento",
            common::seven_zip(&many_refs),
            few,
            ReadStatus::Partial,
            vec![Format::Unknown, Format::Unknown],
        ),
        (
            "7z-truncado",
            truncated,
            Budget::default(),
            ReadStatus::ParserError,
            vec![],
        ),
        (
            "nome-repetido",
            common::seven_zip(&[("a.txt", b"um"), ("a.txt", b"dois")]),
            Budget::default(),
            ReadStatus::Complete,
            vec![Format::Unknown, Format::Unknown],
        ),
    ];
    for (name, bytes, budget, status, children) in cases {
        let out = common::run(&bytes, budget);
        check_parser_invariants(&out, &budget).unwrap_or_else(|e| panic!("T-SZ-01/{name}: {e}"));
        let archive = out
            .subjects
            .iter()
            .find(|s| s.format == Format::SevenZip)
            .unwrap_or_else(|| panic!("T-SZ-01/{name}: 7z não reconhecido"));
        assert_eq!(
            archive.read_status, status,
            "T-SZ-01/{name}: {:?}",
            archive.gaps
        );
        let got: Vec<Format> = out.subjects.iter().skip(1).map(|s| s.format).collect();
        assert_eq!(got, children, "T-SZ-01/{name}: filhos");
        if name == "nome-repetido" {
            assert!(
                out.evidence.iter().any(|e| e.evidence_id.ends_with("-dup")),
                "T-SZ-01/{name}: evidência"
            );
        }
        if name == "entrada-acima-do-orcamento" {
            assert_eq!(
                out.subjects[1].read_status,
                ReadStatus::BudgetExceeded,
                "T-SZ-01/{name}: filho"
            );
        }
    }

    // via-worker: o mesmo 7z analisado no worker contido devolve a mesma árvore.
    let dir = std::env::temp_dir().join(format!("cerberus-t-sz-01-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mod.7z");
    std::fs::write(&path, &normal).unwrap();
    let worker = Isolation::Worker(PathBuf::from(env!("CARGO_BIN_EXE_cerberus")));
    let report = scan_paths_with(
        &[path.as_path()],
        Budget::default(),
        &worker,
        &Engines::default(),
    );
    let formats: Vec<Format> = report.subjects.iter().map(|s| s.format).collect();
    assert_eq!(
        formats,
        [Format::SevenZip, Format::Unknown, Format::Pe],
        "T-SZ-01/via-worker: {:?}",
        report.subjects[0].gaps
    );
    let _ = std::fs::remove_dir_all(dir);
}
