//! Área COV — estágios de cobertura registrados pelo núcleo (ADR-017).
//! Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md. Fixtures: binário benigno do próprio
//! Cerberus, PE mínimo sintético, texto inerte e o modelo sintético de tests/fixtures/ml.

mod common;

use std::path::{Path, PathBuf};

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::{Assessment, ReadStatus, ScanReport, StageStatus};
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

fn assessment(report: &ScanReport, id: &str) -> Assessment {
    report
        .findings
        .iter()
        .find(|f| f.subject_id == id)
        .map(|f| f.assessment)
        .unwrap_or_else(|| panic!("sem achado para {id}"))
}

/// OSS-01 · OP-001: falha ou limite no plano mínimo nunca vira "ausência de evidências".
/// Concorrentes devolvem "limpo" para arquivo acima do limite ou regras ausentes.
#[test]
fn t_cov_02_limite_erro_e_ausencia_nunca_viram_sem_evidencia() {
    let dir = std::env::temp_dir().join(format!("cerberus-t-cov-02-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let small = dir.join("minimo.exe");
    let large = dir.join("grande.bin");
    let slow = dir.join("lento.bin");
    std::fs::write(&small, minimal_pe64()).unwrap();
    std::fs::write(&large, vec![b'a'; 4096]).unwrap();
    std::fs::write(&slow, vec![0u8; 64 * 1024]).unwrap();
    let list = dir.join("lista.json");
    std::fs::write(&list, r#"{"name": "vazia", "version": "1", "entries": []}"#).unwrap();
    let rules = dir.join("inerte.yar");
    std::fs::write(&rules, "rule nunca { condition: false }").unwrap();
    // Laço quadrático sobre 64 KiB: termina só pelo prazo do YARA-X (granularidade de 1 s).
    // O índice para em filesize - 1: `uint8(filesize)` é indefinido e encerraria o `for all`.
    let heavy = dir.join("pesada.yar");
    std::fs::write(
        &heavy,
        "rule pesada { condition: for all i in (0..filesize - 1) : \
         (for all j in (0..filesize - 1) : (uint8(j) != uint8(i) + 1)) }",
    )
    .unwrap();

    let hash_only = load_engines(&[list.as_path()], &[]).unwrap();
    let full = load_engines(&[list.as_path()], &[rules.as_path()]).unwrap();
    let slow_rules = load_engines(&[list.as_path()], &[heavy.as_path()]).unwrap();
    let tight = Budget {
        max_file_bytes: 1024,
        ..Budget::default()
    };
    let quick = Budget {
        max_item_ms: 1,
        ..Budget::default()
    };
    let scan = |paths: &[&Path], budget: Budget, engines: &Engines| {
        scan_paths_with(paths, budget, &Isolation::InProcess, engines)
    };
    let control = scan(&[small.as_path()], Budget::default(), &full);
    let no_rules = scan(&[small.as_path()], Budget::default(), &hash_only);
    let over = scan(&[large.as_path()], tight, &full);
    let timeout = scan(&[slow.as_path()], quick, &slow_rules);
    std::fs::remove_dir_all(&dir).ok();

    // Controle: com o plano mínimo satisfeito, o mesmo PE é "ausência de evidências".
    assert_eq!(
        assessment(&control, "s0"),
        Assessment::NoEvidenceDetected,
        "T-COV-02/controle: {:?} {:?}",
        control.findings[0].reason,
        control.subjects[0].scanned_by
    );
    assert_eq!(
        assessment(&no_rules, "s0"),
        Assessment::Inconclusive,
        "T-COV-02/sem-regras"
    );
    assert_eq!(
        over.subjects[0].read_status,
        ReadStatus::BudgetExceeded,
        "T-COV-02/acima-do-orcamento-leitura"
    );
    assert_eq!(
        assessment(&over, "s0"),
        Assessment::Inconclusive,
        "T-COV-02/acima-do-orcamento"
    );
    let subject = &timeout.subjects[0];
    assert!(
        !subject.scanned_by.iter().any(|e| e.starts_with("yara-x")),
        "T-COV-02/timeout-sem-motor: {:?} {:?} {:?}",
        subject.scanned_by,
        subject.gaps,
        subject.read_status
    );
    assert!(
        subject
            .gaps
            .iter()
            .any(|g| g.contains("YARA-X não concluiu")),
        "T-COV-02/timeout-com-motivo: {:?}",
        subject.gaps
    );
    assert_eq!(
        assessment(&timeout, "s0"),
        Assessment::Inconclusive,
        "T-COV-02/timeout"
    );
    // Todo inconclusivo traz o motivo escrito pela política.
    for report in [&no_rules, &over, &timeout] {
        assert!(!report.findings[0].reason.is_empty(), "T-COV-02/motivo");
    }
}
