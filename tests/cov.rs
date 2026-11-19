//! Área COV — estágios de cobertura registrados pelo núcleo (ADR-017).
//! Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md. Fixtures: binário benigno do próprio
//! Cerberus, PE mínimo sintético, texto inerte e o modelo sintético de tests/fixtures/ml.

mod common;

use std::path::{Path, PathBuf};

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::{ScanReport, StageStatus};
use cerberus::scan::{Engines, Isolation, load_engines, load_model, scan_paths_with};
use common::{minimal_pe64, own_binary};

fn status(report: &ScanReport, id: &str, stage: &str) -> Option<StageStatus> {
    let subject = report.subjects.iter().find(|s| s.subject_id == id)?;
    subject
        .stages
        .iter()
        .find(|r| r.stage == stage)
        .map(|r| r.status)
}

#[test]
fn t_cov_01_estagios_opcionais_tem_estado_explicito() {
    let dir = std::env::temp_dir().join(format!("cerberus-t-cov-01-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let files = [
        ("cerberus.exe", own_binary()),
        ("minimo.exe", minimal_pe64()),
        ("leia.txt", b"texto inerte".to_vec()),
    ];
    let paths: Vec<PathBuf> = files
        .iter()
        .map(|(name, content)| {
            let p = dir.join(name);
            std::fs::write(&p, content).unwrap();
            p
        })
        .collect();
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    // Regra sintética de empacotamento que casa em qualquer PE: força a verificação da assinatura.
    let packing = dir.join("empacotamento.yar");
    std::fs::write(
        &packing,
        "import \"pe\"\nrule teste_empacotamento { meta: cerberus = \"packing\" condition: pe.is_pe }",
    )
    .unwrap();
    let model = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ml/modelo.json");

    let plain = scan_paths_with(
        &refs,
        Budget::default(),
        &Isolation::InProcess,
        &Engines::default(),
    );
    let full = scan_paths_with(
        &refs,
        Budget::default(),
        &Isolation::InProcess,
        &Engines {
            model: Some(load_model(&model).unwrap()),
            ..load_engines(&[], &[packing.as_path()]).unwrap()
        },
    );
    std::fs::remove_dir_all(&dir).ok();

    // (caso, relatório, objeto, estágio, estado esperado)
    type Case<'a> = (
        &'a str,
        &'a ScanReport,
        &'a str,
        &'a str,
        Option<StageStatus>,
    );
    let cases: [Case; 8] = [
        (
            "ml-sem-modelo-desligado",
            &plain,
            "s0",
            "ml",
            Some(StageStatus::Disabled),
        ),
        (
            "ml-com-modelo-concluido",
            &full,
            "s0",
            "ml",
            Some(StageStatus::Completed),
        ),
        (
            "ml-pe-minimo-concluido",
            &full,
            "s1",
            "ml",
            Some(StageStatus::Completed),
        ),
        (
            "assinatura-sem-empacotamento-nao-aplicavel",
            &plain,
            "s0",
            "signature",
            Some(StageStatus::NotApplicable),
        ),
        (
            "assinatura-com-empacotamento-concluida",
            &full,
            "s1",
            "signature",
            Some(StageStatus::Completed),
        ),
        ("texto-sem-estagio-de-ml", &full, "s2", "ml", None),
        (
            "texto-sem-estagio-de-assinatura",
            &full,
            "s2",
            "signature",
            None,
        ),
        ("ml-texto-sem-modelo", &plain, "s2", "ml", None),
    ];
    for (name, report, id, stage, expected) in cases {
        assert_eq!(status(report, id, stage), expected, "T-COV-01/{name}");
    }
    // Todo estado diferente de concluído traz o motivo escrito pelo núcleo.
    let detail = full.subjects[0]
        .stages
        .iter()
        .chain(&plain.subjects[0].stages)
        .filter_map(|r| r.detail.as_deref())
        .collect::<Vec<_>>();
    assert!(
        detail.iter().all(|d| !d.is_empty()),
        "T-COV-01/motivo-nao-vazio"
    );
}
