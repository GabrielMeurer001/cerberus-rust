//! Área SIG — assinatura Authenticode do arquivo selecionado (ADR-012).
//! Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md

mod common;

use std::fs::File;
use std::path::PathBuf;

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::{Assessment, Indicator};
use cerberus::scan::{Engines, Isolation, load_engines, scan_paths_with};
use cerberus::signature::{self, Signature};

/// Binários da Microsoft com assinatura embutida (não por catálogo) que vêm no Windows.
const SIGNED_CANDIDATES: [&str; 4] = [
    r"C:\Windows\System32\MpSigStub.exe",
    r"C:\Windows\System32\xgamehelper.exe",
    r"C:\Windows\System32\xgamecontrol.exe",
    r"C:\Windows\System32\microsoft.windows.softwarelogo.showdesktop.exe",
];

fn workdir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cerberus-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Cópia local de um PE assinado: o teste nunca lê nem altera o original no System32.
fn signed_copy(dir: &std::path::Path) -> PathBuf {
    let source = SIGNED_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|p| {
            File::open(p).is_ok_and(|f| matches!(signature::verify(&f), Signature::Valid { .. }))
        })
        .expect("T-SIG-01: nenhum PE com assinatura embutida conhecido nesta máquina");
    let copy = dir.join("assinado.exe");
    std::fs::copy(&source, &copy).unwrap();
    copy
}

#[test]
fn t_sig_01_assinatura_verificada_no_nucleo_e_lida_pela_politica() {
    let dir = workdir("t-sig-01");
    let signed = signed_copy(&dir);
    let unsigned = dir.join("sem-assinatura.exe");
    std::fs::write(&unsigned, common::minimal_pe64()).unwrap();
    let tampered = dir.join("alterado.exe");
    let mut bytes = std::fs::read(&signed).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xFF;
    std::fs::write(&tampered, bytes).unwrap();

    // (caso, arquivo, resultado esperado)
    type Case<'a> = (&'a str, &'a PathBuf, fn(&Signature) -> bool);
    let cases: [Case; 3] = [
        (
            "assinado-valido",
            &signed,
            |s| matches!(s, Signature::Valid { signer } if !signer.is_empty()),
        ),
        ("pe-sem-assinatura", &unsigned, |s| {
            *s == Signature::Unsigned
        }),
        ("alterado-depois-de-assinado", &tampered, |s| {
            *s == Signature::BadDigest
        }),
    ];
    for (name, path, ok) in cases {
        let got = signature::verify(&File::open(path).unwrap());
        assert!(ok(&got), "T-SIG-01/{name}: {got:?}");
    }

    // ponta-a-ponta: só o arquivo selecionado em PE recebe a evidência, vinda do núcleo.
    let rules = dir.join("upx.yar");
    // Regra sintética de empacotamento que casa em qualquer PE.
    std::fs::write(
        &rules,
        "import \"pe\"\nrule teste_empacotamento { meta: cerberus = \"packing\" condition: pe.is_pe }",
    )
    .unwrap();
    let hashes = dir.join("vazia.json");
    std::fs::write(&hashes, r#"{"name":"vazia","version":"1","entries":[]}"#).unwrap();
    let engines: Engines = load_engines(&[hashes.as_path()], &[rules.as_path()]).unwrap();
    let worker = Isolation::Worker(PathBuf::from(env!("CARGO_BIN_EXE_cerberus")));
    let text = dir.join("texto.txt");
    std::fs::write(&text, b"texto inerte").unwrap();
    let report = scan_paths_with(
        &[signed.as_path(), unsigned.as_path(), text.as_path()],
        Budget::default(),
        &worker,
        &engines,
    );
    let signature_of = |id: &str| {
        report
            .evidence
            .iter()
            .find(|e| e.subject_id == id && e.origin == signature::ENGINE)
            .map(|e| e.indicator)
    };
    assert_eq!(
        signature_of("s0"),
        Some(Some(Indicator::ValidSignature)),
        "T-SIG-01/evidencia-no-assinado"
    );
    assert_eq!(
        signature_of("s1"),
        Some(None),
        "T-SIG-01/evidencia-sem-indicador-no-sem-assinatura"
    );
    assert_eq!(signature_of("s2"), None, "T-SIG-01/nao-pe-sem-verificacao");
    let assessment = |id: &str| {
        report
            .findings
            .iter()
            .find(|f| f.subject_id == id)
            .map(|f| f.assessment)
            .unwrap()
    };
    // empacotamento-assinado-vira-contexto e empacotamento-sem-assinatura-e-suspeito, ponta a ponta.
    assert_eq!(
        assessment("s0"),
        Assessment::NoEvidenceDetected,
        "T-SIG-01/empacotado-assinado"
    );
    assert_eq!(
        assessment("s1"),
        Assessment::Suspicious,
        "T-SIG-01/empacotado-sem-assinatura"
    );
}
