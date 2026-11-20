//! T-DATA-01: dado sem código reconhecido pelo conteúdo (ADR-023). Fixtures sintéticas e inertes.

mod common;

use std::path::{Path, PathBuf};

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::{Assessment, Format, ReadStatus, ScanReport};
use cerberus::parsers::data_kind;
use cerberus::scan::{Isolation, load_engines, scan_paths_with};
use common::minimal_pe64;
use sha2::{Digest, Sha256};

fn finding(report: &ScanReport, locator_end: &str) -> (Format, ReadStatus, Assessment, String) {
    let s = report
        .subjects
        .iter()
        .find(|s| s.parent_id.is_none() && s.locator.ends_with(locator_end))
        .unwrap();
    let f = report
        .findings
        .iter()
        .find(|f| f.subject_id == s.subject_id)
        .unwrap();
    (s.format, s.read_status, f.assessment, f.reason.clone())
}

#[test]
fn t_data_01_dado_reconhecido_pelo_conteudo_e_lido_inteiro() {
    let dir = std::env::temp_dir().join(format!("cerberus-t-data-01-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&[0u8; 32]);
    let bad_json = b"{\"carga\": \"marcador-ruim\"}".to_vec();
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("sfx.bundle", [b"UnityFS\0".as_slice(), &[7u8; 64]].concat()),
        ("icone.png", png),
        (
            "catalog.json",
            br#"{"m_Keys": ["a", "b"], "n": 1}"#.to_vec(),
        ),
        ("ruim.json", bad_json.clone()),
        ("quebrado.json", b"{\"aberto\": ".to_vec()),
        ("instalar.ps1", b"Write-Host 'texto de script'".to_vec()),
        ("disfarcado.bundle", minimal_pe64()),
        ("lista.json.txt", b"[1, 2,".to_vec()),
    ];
    let paths: Vec<PathBuf> = files
        .iter()
        .map(|(name, bytes)| {
            let p = dir.join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        })
        .collect();
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    let list = dir.join("hashes.json");
    std::fs::write(
        &list,
        format!(
            r#"{{"name":"t","version":"1","entries":[{{"sha256":"{:x}","verdict":"known_malicious"}}]}}"#,
            Sha256::digest(b"UnityFS\0".iter().chain([7u8; 64].iter()).copied().collect::<Vec<u8>>())
        ),
    )
    .unwrap();
    let rules = dir.join("regra.yar");
    std::fs::write(
        &rules,
        "rule marcador { meta: cerberus = \"malicious\" strings: $a = \"marcador-ruim\" condition: $a }",
    )
    .unwrap();
    let engines = load_engines(&[list.as_path()], &[rules.as_path()]).unwrap();
    let report = scan_paths_with(&refs, Budget::default(), &Isolation::InProcess, &engines);
    std::fs::remove_dir_all(&dir).ok();

    // (caso, arquivo, formato, leitura, avaliação)
    let cases = [
        (
            "png-limpo",
            "icone.png",
            Format::Data,
            ReadStatus::Complete,
            Assessment::NoEvidenceDetected,
        ),
        (
            "json-valido-limpo",
            "catalog.json",
            Format::Data,
            ReadStatus::Complete,
            Assessment::NoEvidenceDetected,
        ),
        // O hash continua valendo para dado: lista de maliciosos acusa o bundle.
        (
            "bundle-hash-malicioso",
            "sfx.bundle",
            Format::Data,
            ReadStatus::Complete,
            Assessment::ThreatIdentified,
        ),
        // E o YARA lê o dado inteiro.
        (
            "json-com-regra",
            "ruim.json",
            Format::Data,
            ReadStatus::Complete,
            Assessment::ThreatIdentified,
        ),
        (
            "json-quebrado-segue-nao-suportado",
            "quebrado.json",
            Format::Unknown,
            ReadStatus::Unsupported,
            Assessment::Inconclusive,
        ),
        (
            "script-nao-e-dado",
            "instalar.ps1",
            Format::Unknown,
            ReadStatus::Unsupported,
            Assessment::Inconclusive,
        ),
        (
            "extensao-nao-decide",
            "lista.json.txt",
            Format::Unknown,
            ReadStatus::Unsupported,
            Assessment::Inconclusive,
        ),
    ];
    for (case, file, format, read, assessment) in cases {
        let (f, r, a, reason) = finding(&report, file);
        assert_eq!(
            (f, r, a),
            (format, read, assessment),
            "T-DATA-01/{case}: {reason}"
        );
    }
    // PE com extensão de bundle continua PE: o conteúdo decide, não a extensão.
    assert_eq!(
        finding(&report, "disfarcado.bundle").0,
        Format::Pe,
        "T-DATA-01/pe-disfarcado"
    );

    // detector: cada assinatura da lista fechada, e nada fora dela.
    let kinds = [
        (b"UnityWeb\0xx".to_vec(), Some("Unity AssetBundle")),
        (b"\xFF\xD8\xFF\xE0".to_vec(), Some("imagem JPEG")),
        (b"GIF89a".to_vec(), Some("imagem GIF")),
        (b"RIFF\0\0\0\0WEBPVP8 ".to_vec(), Some("imagem WebP")),
        (b"RIFF\0\0\0\0WAVEfmt ".to_vec(), Some("áudio WAV")),
        (b"OggS\0".to_vec(), Some("áudio/vídeo Ogg")),
        (b"fLaC".to_vec(), Some("áudio FLAC")),
        (b"\0\0\0\x18ftypmp42".to_vec(), Some("vídeo MP4/MOV")),
        (b"\x1A\x45\xDF\xA3".to_vec(), Some("vídeo WebM/MKV")),
        (b"wOF2".to_vec(), Some("fonte OpenType/WOFF")),
        (b"\xEF\xBB\xBF [true]".to_vec(), Some("JSON")),
        (b"\"so texto\"".to_vec(), None),
        (b"%PDF-1.7".to_vec(), None),
        (b"\xD0\xCF\x11\xE0".to_vec(), None),
        (b"#!/bin/sh".to_vec(), None),
        (Vec::new(), None),
    ];
    for (bytes, expected) in kinds {
        assert_eq!(data_kind(&bytes), expected, "T-DATA-01/detector {bytes:?}");
    }
}
