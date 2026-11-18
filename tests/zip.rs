//! Área ZIP — enumeração de ZIP em memória. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! Fixtures: ZIPs montados aqui com conteúdo de texto inerte e o próprio binário do Cerberus.

use std::io::{Cursor, Write};

use cerberus::domain::budget::{Budget, Collected, Expansion};
use cerberus::domain::contract::{Format, ReadStatus, Subject};
use cerberus::parsers::analyze_object;
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

const STORED: CompressionMethod = CompressionMethod::Stored;
const DEFLATED: CompressionMethod = CompressionMethod::Deflated;

fn zip_of(entries: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content, method) in entries {
        if name.ends_with('/') {
            w.add_directory(*name, SimpleFileOptions::default())
                .unwrap();
            continue;
        }
        w.start_file(
            *name,
            SimpleFileOptions::default().compression_method(*method),
        )
        .unwrap();
        w.write_all(content).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Substitui todas as ocorrências de `from` (mesmo tamanho) por `to`.
fn patch(bytes: &mut [u8], from: &[u8], to: &[u8]) {
    assert_eq!(from.len(), to.len());
    let mut i = 0;
    while i + from.len() <= bytes.len() {
        if &bytes[i..i + from.len()] == from {
            bytes[i..i + from.len()].copy_from_slice(to);
        }
        i += 1;
    }
}

/// Altera um campo u16 nos cabeçalhos local (`PK\x03\x04`) e central (`PK\x01\x02`) de um ZIP
/// de uma entrada. `local`/`central` são offsets do campo após a assinatura.
fn patch_header_u16(bytes: &mut [u8], local: usize, central: usize, f: impl Fn(u16) -> u16) {
    for (sig, offset) in [(b"PK\x03\x04", local), (b"PK\x01\x02", central)] {
        let at = bytes.windows(4).position(|w| w == sig).unwrap() + offset;
        let v = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        bytes[at..at + 2].copy_from_slice(&f(v).to_le_bytes());
    }
}

fn run(bytes: &[u8], budget: Budget) -> Collected {
    let mut out = Collected::default();
    let root = Subject::new("s0", None, "t.zip");
    analyze_object(
        root,
        "t.zip",
        bytes,
        0,
        &budget,
        &mut Expansion::default(),
        &mut out,
    );
    out
}

fn children<'a>(out: &'a Collected, parent: &str) -> Vec<&'a Subject> {
    out.subjects
        .iter()
        .filter(|s| s.parent_id.as_deref() == Some(parent))
        .collect()
}

fn own_binary() -> Vec<u8> {
    std::fs::read(env!("CARGO_BIN_EXE_cerberus")).unwrap()
}

#[test]
fn t_zip_01_zip_valido_enumerado_sem_extracao() {
    let exe = own_binary();
    // Dois registros com o mesmo nome: ambos viram objetos e o repetido gera observação.
    let mut dup = zip_of(&[("dup.txt", b"um", STORED), ("dux.txt", b"dois", STORED)]);
    patch(&mut dup, b"dux.txt", b"dup.txt");
    // (caso, zip, nomes esperados dos filhos em ordem, formatos, evidências de nome repetido)
    type Case<'a> = (&'a str, Vec<u8>, Vec<&'a str>, Vec<Format>, usize);
    let cases: [Case; 4] = [
        ("vazio", zip_of(&[]), vec![], vec![], 0),
        (
            "entradas-simples-com-diretorio",
            zip_of(&[
                ("pasta/", b"", STORED),
                ("pasta/a.txt", b"texto inerte a", STORED),
                ("b.txt", b"texto inerte b", DEFLATED),
            ]),
            vec!["pasta/a.txt", "b.txt"],
            vec![Format::Unknown, Format::Unknown],
            0,
        ),
        (
            "nome-repetido",
            dup,
            vec!["dup.txt", "dup.txt"],
            vec![Format::Unknown; 2],
            1,
        ),
        (
            "pe-dentro-do-zip",
            zip_of(&[("mod/tool.exe", &exe, DEFLATED)]),
            vec!["mod/tool.exe"],
            vec![Format::Pe],
            0,
        ),
    ];
    for (name, bytes, names, formats, dup_evidence) in cases {
        let out = run(&bytes, Budget::default());
        let root = &out.subjects[0];
        assert_eq!(root.format, Format::Zip, "T-ZIP-01/{name}");
        assert_eq!(
            root.read_status,
            ReadStatus::Complete,
            "T-ZIP-01/{name}: {:?}",
            root.gaps
        );
        let kids = children(&out, "s0");
        let got: Vec<&str> = kids
            .iter()
            .map(|k| k.locator.strip_prefix("t.zip!/").unwrap())
            .collect();
        assert_eq!(got, names, "T-ZIP-01/{name}: entradas");
        let got_formats: Vec<Format> = kids.iter().map(|k| k.format).collect();
        assert_eq!(got_formats, formats, "T-ZIP-01/{name}: formatos");
        let ids: std::collections::HashSet<&str> =
            kids.iter().map(|k| k.subject_id.as_str()).collect();
        assert_eq!(ids.len(), kids.len(), "T-ZIP-01/{name}: IDs distintos");
        let dups = out
            .evidence
            .iter()
            .filter(|e| e.evidence_id.ends_with("-dup"))
            .count();
        assert_eq!(dups, dup_evidence, "T-ZIP-01/{name}: nome repetido");
        for k in &kids {
            assert!(k.sha256.is_some(), "T-ZIP-01/{name}: sha256 do conteúdo");
            if k.format == Format::Pe {
                assert_eq!(k.read_status, ReadStatus::Complete, "T-ZIP-01/{name}: PE");
                assert_eq!(
                    k.sha256.as_deref(),
                    Some(format!("{:x}", Sha256::digest(&exe)).as_str()),
                    "T-ZIP-01/{name}: hash do PE interno"
                );
            }
        }
    }
}

#[test]
fn t_zip_02_zip_quebrado_ou_ilegivel_gera_status_e_lacuna() {
    let base = zip_of(&[("a.txt", b"texto inerte", STORED)]);
    let truncated = base[..base.len() - 10].to_vec();
    let mut encrypted = base.clone();
    patch_header_u16(&mut encrypted, 6, 8, |flags| flags | 1);
    let mut unsupported = base.clone();
    patch_header_u16(&mut unsupported, 8, 10, |_| 99);
    let mut bad_crc = base.clone();
    patch(&mut bad_crc, b"texto inerte", b"texto INERTE");
    // EOCD: total de entradas no disco (+8) e total geral (+10).
    let eocd = base.windows(4).rposition(|w| w == b"PK").unwrap();
    let mut zip64 = base.clone();
    zip64[eocd + 10..eocd + 12].copy_from_slice(&u16::MAX.to_le_bytes());
    let mut missing_record = base.clone();
    for at in [eocd + 8, eocd + 10] {
        missing_record[at..at + 2].copy_from_slice(&2u16.to_le_bytes());
    }
    // (caso, zip, status do pai, status do filho ou None, trecho esperado em lacuna)
    type Case<'a> = (&'a str, Vec<u8>, ReadStatus, Option<ReadStatus>, &'a str);
    let cases: [Case; 7] = [
        (
            "zip64-nao-suportado",
            zip64,
            ReadStatus::Unsupported,
            None,
            "ZIP64",
        ),
        (
            "registro-central-ilegivel",
            missing_record,
            ReadStatus::Partial,
            Some(ReadStatus::Unsupported),
            "registro 1 do diretório central ilegível",
        ),
        (
            "truncado-no-diretorio-central",
            truncated,
            ReadStatus::ParserError,
            None,
            "ZIP inválido",
        ),
        (
            "lixo-com-magic-pk",
            b"PK\x03\x04lixo".to_vec(),
            ReadStatus::ParserError,
            None,
            "ZIP inválido",
        ),
        (
            "entrada-cifrada",
            encrypted,
            ReadStatus::Partial,
            Some(ReadStatus::Encrypted),
            "cifrada",
        ),
        (
            "metodo-nao-suportado",
            unsupported,
            ReadStatus::Partial,
            Some(ReadStatus::Unsupported),
            "método",
        ),
        (
            "crc-corrompido",
            bad_crc,
            ReadStatus::Partial,
            Some(ReadStatus::ParserError),
            "CRC",
        ),
    ];
    for (name, bytes, parent_status, child_status, fragment) in cases {
        let out = run(&bytes, Budget::default());
        let root = &out.subjects[0];
        assert_eq!(
            root.read_status, parent_status,
            "T-ZIP-02/{name}: {:?}",
            root.gaps
        );
        assert!(!root.gaps.is_empty(), "T-ZIP-02/{name}: lacuna no pai");
        let kids = children(&out, "s0");
        assert_eq!(
            kids.first().map(|k| k.read_status),
            child_status,
            "T-ZIP-02/{name}: filho"
        );
        let all_gaps: Vec<&String> = out.subjects.iter().flat_map(|s| &s.gaps).collect();
        assert!(
            all_gaps.iter().any(|g| g.contains(fragment)),
            "T-ZIP-02/{name}: lacuna com '{fragment}', obtido {all_gaps:?}"
        );
    }
}

#[test]
fn t_zip_03_aninhamento_e_expansao_respeitam_orcamento() {
    let inner = zip_of(&[("a.txt", b"texto inerte", STORED)]);
    let nested = zip_of(&[("inner.zip", &inner, STORED)]);
    let mut enc_inner = inner.clone();
    patch_header_u16(&mut enc_inner, 6, 8, |flags| flags | 1);
    let nested_enc = zip_of(&[("inner.zip", &enc_inner, STORED)]);
    let zeros = vec![0u8; 4 * 1024 * 1024];
    let bomb = zip_of(&[("zeros.bin", &zeros, DEFLATED)]);
    let many = zip_of(&[
        ("1.txt", b"1", STORED),
        ("2.txt", b"2", STORED),
        ("3.txt", b"3", STORED),
        ("4.txt", b"4", STORED),
        ("5.txt", b"5", STORED),
    ]);
    let default = Budget::default();
    let shallow = Budget {
        max_depth: 1,
        ..default
    };
    let small_expansion = Budget {
        max_expanded_bytes: 1024 * 1024,
        ..default
    };
    let few_entries = Budget {
        max_entries: 2,
        ..default
    };
    // (caso, zip, orçamento, status por subject_id em ordem)
    type Case<'a> = (&'a str, Vec<u8>, Budget, Vec<(&'a str, ReadStatus)>);
    let cases: [Case; 5] = [
        (
            "aninhado-dentro-do-orcamento",
            nested.clone(),
            default,
            vec![
                ("s0", ReadStatus::Complete),
                ("s0/0", ReadStatus::Complete),
                ("s0/0/0", ReadStatus::Unsupported),
            ],
        ),
        (
            "profundidade-excedida",
            nested,
            shallow,
            vec![
                ("s0", ReadStatus::Partial),
                ("s0/0", ReadStatus::BudgetExceeded),
            ],
        ),
        (
            "bomba-de-expansao",
            bomb,
            small_expansion,
            vec![
                ("s0", ReadStatus::Partial),
                ("s0/0", ReadStatus::BudgetExceeded),
            ],
        ),
        (
            "entradas-acima-do-orcamento",
            many,
            few_entries,
            vec![
                ("s0", ReadStatus::Partial),
                ("s0/0", ReadStatus::Unsupported),
                ("s0/1", ReadStatus::Unsupported),
            ],
        ),
        (
            "lacuna-propaga-ao-avo",
            nested_enc,
            default,
            vec![
                ("s0", ReadStatus::Partial),
                ("s0/0", ReadStatus::Partial),
                ("s0/0/0", ReadStatus::Encrypted),
            ],
        ),
    ];
    for (name, bytes, budget, expected) in cases {
        let out = run(&bytes, budget);
        let got: Vec<(&str, ReadStatus)> = out
            .subjects
            .iter()
            .map(|s| (s.subject_id.as_str(), s.read_status))
            .collect();
        assert_eq!(got, expected, "T-ZIP-03/{name}");
        for s in &out.subjects {
            if s.read_status != ReadStatus::Complete {
                assert!(
                    !s.gaps.is_empty(),
                    "T-ZIP-03/{name}: lacuna oculta em {}",
                    s.subject_id
                );
            }
            assert!(
                s.bytes_read <= budget.max_expanded_bytes.max(bytes.len() as u64),
                "T-ZIP-03/{name}: {} leu além do orçamento",
                s.subject_id
            );
        }
    }
}
