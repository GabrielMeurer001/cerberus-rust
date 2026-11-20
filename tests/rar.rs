//! Área RAR — contêiner RAR via UnRAR (ADR-013). Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! RAR 5 sintético montado no teste (método "store", sem compressão): não depende do WinRAR.

mod common;

use std::path::PathBuf;

use cerberus::domain::budget::{Budget, Collected, Expansion};
use cerberus::domain::contract::{Format, ReadStatus, Subject};
use cerberus::parsers::{analyze_object, check_parser_invariants};
use cerberus::rar::UnrarExtractor;
use cerberus::scan::{Engines, Isolation, scan_paths_with};

fn run_with_unrar(bytes: &[u8], budget: Budget) -> Collected {
    let mut out = Collected::default();
    let mut rar = UnrarExtractor::new(std::env::temp_dir());
    let mut expansion = Expansion {
        rar: Some(&mut rar),
        ..Expansion::default()
    };
    analyze_object(
        Subject::new("s0", None, "t.rar"),
        "t.rar",
        bytes,
        0,
        &budget,
        &mut expansion,
        &mut out,
    );
    out
}

fn leftovers() -> usize {
    let prefix = format!("cerberus-{}-", std::process::id());
    std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .count()
}

#[test]
fn t_rar_01_rar_extraido_pelo_unrar_sob_orcamento() {
    let pe = common::minimal_pe64();
    let normal = common::rar5(&[("leia.txt", b"texto inerte"), ("bin\\tool.exe", &pe)]);
    let mut corrupted = normal.clone();
    // Troca um byte do conteúdo do texto: o CRC32 da entrada deixa de conferir.
    let at = corrupted.windows(5).position(|w| w == b"texto").unwrap();
    corrupted[at] ^= 0xFF;
    let mut truncated = normal.clone();
    truncated.truncate(normal.len() / 2);
    let small = Budget {
        max_parse_bytes: 512,
        ..Budget::default()
    };

    // (caso, bytes, orçamento, status do RAR, formatos dos filhos)
    type Case<'a> = (&'a str, Vec<u8>, Budget, ReadStatus, Vec<Format>);
    let cases: [Case; 6] = [
        (
            "rar-com-pe-e-texto",
            normal.clone(),
            Budget::default(),
            ReadStatus::Complete,
            vec![Format::Unknown, Format::Pe],
        ),
        (
            "rar-dentro-de-zip",
            common::zip_of(&[("mod.rar", &normal, common::STORED)]),
            Budget::default(),
            ReadStatus::Complete,
            vec![Format::Rar, Format::Unknown, Format::Pe],
        ),
        (
            "nome-repetido",
            common::rar5(&[("a.txt", b"um"), ("a.txt", b"dois")]),
            Budget::default(),
            ReadStatus::Complete,
            vec![Format::Unknown, Format::Unknown],
        ),
        (
            "entrada-acima-do-orcamento",
            normal.clone(),
            small,
            ReadStatus::Partial,
            vec![Format::Unknown, Format::Unknown],
        ),
        (
            "crc-da-entrada-nao-confere",
            corrupted,
            Budget::default(),
            ReadStatus::Partial,
            vec![Format::Unknown],
        ),
        (
            "rar-truncado",
            truncated,
            Budget::default(),
            ReadStatus::Partial,
            vec![Format::Unknown, Format::Unknown],
        ),
    ];
    for (name, bytes, budget, status, children) in cases {
        let out = run_with_unrar(&bytes, budget);
        check_parser_invariants(&out, &budget).unwrap_or_else(|e| panic!("T-RAR-01/{name}: {e}"));
        let archive = out
            .subjects
            .iter()
            .find(|s| s.format == Format::Rar)
            .unwrap_or_else(|| panic!("T-RAR-01/{name}: RAR não reconhecido"));
        assert_eq!(
            archive.read_status, status,
            "T-RAR-01/{name}: {:?}",
            archive.gaps
        );
        let got: Vec<Format> = out.subjects.iter().skip(1).map(|s| s.format).collect();
        assert_eq!(got, children, "T-RAR-01/{name}: filhos {:?}", out.subjects);
        if name == "nome-repetido" {
            assert!(
                out.evidence.iter().any(|e| e.evidence_id.ends_with("-dup")),
                "T-RAR-01/{name}: evidência"
            );
        }
        if name == "entrada-acima-do-orcamento" {
            assert_eq!(
                out.subjects[2].read_status,
                ReadStatus::BudgetExceeded,
                "T-RAR-01/{name}: PE"
            );
        }
    }
    assert_eq!(leftovers(), 0, "T-RAR-01/rascunho-apagado");

    // sem-extrator: fora do worker e dos testes, RAR sem UnRAR fica como lacuna explícita.
    let out = common::run(&normal, Budget::default());
    assert_eq!(
        out.subjects[0].read_status,
        ReadStatus::Unsupported,
        "T-RAR-01/sem-extrator"
    );
    assert!(
        !out.subjects[0].gaps.is_empty(),
        "T-RAR-01/sem-extrator: lacuna"
    );

    // via-worker: o worker em LPAC grava o rascunho na pasta privada do AppContainer.
    let dir = std::env::temp_dir().join(format!("cerberus-t-rar-01-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mod.rar");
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
        [Format::Rar, Format::Unknown, Format::Pe],
        "T-RAR-01/via-worker: {:?}",
        report.subjects[0].gaps
    );
    let _ = std::fs::remove_dir_all(dir);
}
