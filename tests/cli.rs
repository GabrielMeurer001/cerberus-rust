//! Área CLI — ponta a ponta. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! Fixtures sintéticas e inertes: só os magic bytes de cada formato, nada executável.

use std::path::PathBuf;
use std::process::Command;

use cerberus::domain::contract::{Assessment, Format, ReadStatus, ScanReport};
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

/// Roda o binário e devolve (código de saída, stdout).
fn cerberus(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_cerberus"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn t_cli_02_eval_grava_rodadas_e_compare_sinaliza_regressao() {
    let dir = workdir("t-cli-02");
    let runs = dir.join("runs");
    let runs = runs.to_str().unwrap();
    let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    let manifest = corpus.join("manifest.json");

    // Manifesto com uma expectativa quebrada, apontando para os mesmos arquivos do corpus.
    let mut broken: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    for c in broken["cases"].as_array_mut().unwrap() {
        let abs = corpus.join(c["path"].as_str().unwrap());
        c["path"] = abs.to_string_lossy().into_owned().into();
    }
    broken["cases"][0]["expect"]["read_status"] = "complete".into();
    let broken_path = dir.join("quebrado.json");
    std::fs::write(&broken_path, serde_json::to_vec(&broken).unwrap()).unwrap();

    let manifest = manifest.to_str().unwrap();
    let (code_a, run_a) = cerberus(&["eval", manifest, "--out", runs]);
    let (code_b, run_b) = cerberus(&["eval", manifest, "--out", runs]);
    let (code_c, run_c) = cerberus(&["eval", broken_path.to_str().unwrap(), "--out", runs]);
    let (run_a, run_b, run_c) = (run_a.trim(), run_b.trim(), run_c.trim());

    // (caso, código obtido, código esperado)
    let cases: [(&str, Option<i32>, Option<i32>); 5] = [
        ("eval-grava-rodada", code_a.max(code_b).max(code_c), Some(0)),
        (
            "compare-sem-regressao-sai-0",
            cerberus(&["eval", "compare", run_a, run_b]).0,
            Some(0),
        ),
        (
            "compare-com-regressao-sai-1",
            cerberus(&["eval", "compare", run_a, run_c]).0,
            Some(1),
        ),
        (
            "rodada-inexistente-sai-2",
            cerberus(&["eval", "compare", run_a, "nao-existe.json"]).0,
            Some(2),
        ),
        (
            "argumentos-invalidos-sai-2",
            cerberus(&["eval", manifest, "--extra"]).0,
            Some(2),
        ),
    ];
    for (name, got, expected) in cases {
        assert_eq!(got, expected, "T-CLI-02/{name}");
    }
    assert_ne!(
        run_a, run_b,
        "T-CLI-02/eval-grava-rodada: rodadas não se sobrescrevem"
    );
    for run in [run_a, run_b, run_c] {
        assert!(
            std::path::Path::new(run).is_file(),
            "T-CLI-02: {run} gravada"
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}
