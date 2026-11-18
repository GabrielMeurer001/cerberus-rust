//! Área CLI — ponta a ponta. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! Fixtures sintéticas e inertes: só os magic bytes de cada formato, nada executável.

use std::path::PathBuf;
use std::process::Command;

use cerberus::contract::{Assessment, Format, ReadStatus, ScanReport};
use sha2::{Digest, Sha256};

fn workdir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cerberus-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn t_cli_01_scan_produz_json_por_arquivo() {
    let dir = workdir("t-cli-01");
    // (caso, nome do arquivo, conteúdo ou None para inexistente, formato, status, nº evidências)
    type Case<'a> = (
        &'a str,
        &'a str,
        Option<&'a [u8]>,
        Format,
        ReadStatus,
        usize,
    );
    let cases: [Case; 5] = [
        (
            "pe-invalido-por-magic",
            "a.exe",
            Some(b"MZ\0\0sintetico"),
            Format::Pe,
            ReadStatus::ParserError,
            0,
        ),
        (
            "zip-vazio-valido",
            "b.zip",
            Some(b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"),
            Format::Zip,
            ReadStatus::Complete,
            0,
        ),
        (
            "desconhecido",
            "c.bin",
            Some(b"texto inerte"),
            Format::Unknown,
            ReadStatus::Unsupported,
            0,
        ),
        (
            "sufixo-incompativel",
            "d.zip",
            Some(b"MZ\0\0"),
            Format::Pe,
            ReadStatus::ParserError,
            1,
        ),
        (
            "arquivo-inexistente",
            "nao-existe.exe",
            None,
            Format::Unknown,
            ReadStatus::IoError,
            0,
        ),
    ];
    let mut paths = Vec::new();
    for (_, file, content, ..) in &cases {
        let path = dir.join(file);
        if let Some(bytes) = content {
            std::fs::write(&path, bytes).unwrap();
        }
        paths.push(path);
    }

    let out = Command::new(env!("CARGO_BIN_EXE_cerberus"))
        .arg("scan")
        .args(&paths)
        .output()
        .unwrap();
    assert!(out.status.success(), "T-CLI-01: saída {:?}", out);
    let report = ScanReport::from_json(&String::from_utf8(out.stdout).unwrap()).unwrap();
    assert_eq!(
        report.subjects.len(),
        cases.len(),
        "T-CLI-01: um objeto por arquivo"
    );
    assert_eq!(
        report.findings.len(),
        cases.len(),
        "T-CLI-01: um achado por objeto"
    );

    for (i, (name, _, content, format, status, n_evidence)) in cases.iter().enumerate() {
        let s = &report.subjects[i];
        assert_eq!(s.format, *format, "T-CLI-01/{name}: formato");
        assert_eq!(s.read_status, *status, "T-CLI-01/{name}: read_status");
        assert_eq!(
            s.gaps.is_empty(),
            *status == ReadStatus::Complete,
            "T-CLI-01/{name}: lacunas {:?}",
            s.gaps
        );
        let sha = content.map(|b| format!("{:x}", Sha256::digest(b)));
        assert_eq!(s.sha256, sha, "T-CLI-01/{name}: sha256");
        let ev = report
            .evidence
            .iter()
            .filter(|e| e.subject_id == s.subject_id)
            .count();
        assert_eq!(ev, *n_evidence, "T-CLI-01/{name}: evidências");
        // F1 não tem motor de detecção: nenhum objeto pode sair como "ausência de evidências".
        assert_eq!(
            report.findings[i].assessment,
            Assessment::Inconclusive,
            "T-CLI-01/{name}"
        );
    }

    let usage = Command::new(env!("CARGO_BIN_EXE_cerberus"))
        .output()
        .unwrap();
    assert_eq!(usage.status.code(), Some(2), "T-CLI-01/sem-argumentos");
    let _ = std::fs::remove_dir_all(dir);
}
