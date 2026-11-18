//! Área EVAL — ledger de avaliação. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! Corpus sintético e inerte gerado numa pasta temporária.

use std::path::{Path, PathBuf};

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::{Assessment, Format, ReadStatus};
use cerberus::eval::{self, ChangeKind, CorpusCase, Expectation, Label, Manifest};
use cerberus::scan::{Engines, Isolation};

fn corpus_dir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cerberus-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), b"texto inerte").unwrap();
    std::fs::write(
        dir.join("z.zip"),
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    )
    .unwrap();
    std::fs::write(dir.join("p.exe"), b"MZ\0\0").unwrap();
    dir
}

fn case(id: &str, path: &str, status: ReadStatus, format: Format) -> CorpusCase {
    CorpusCase {
        id: id.into(),
        path: path.into(),
        label: Label::Synthetic,
        origin: "sintético".into(),
        sha256: None,
        expect: Expectation {
            read_status: Some(status),
            format: Some(format),
            assessment: Some(Assessment::Inconclusive),
        },
    }
}

fn base_cases() -> Vec<CorpusCase> {
    vec![
        case(
            "C-POL-01",
            "a.txt",
            ReadStatus::Unsupported,
            Format::Unknown,
        ),
        case("C-ZIP-01", "z.zip", ReadStatus::Complete, Format::Zip),
        case("C-PE-01", "p.exe", ReadStatus::ParserError, Format::Pe),
    ]
}

fn write_manifest(dir: &Path, name: &str, cases: Vec<CorpusCase>) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, serde_json::to_vec(&Manifest { cases }).unwrap()).unwrap();
    path
}

#[test]
fn t_eval_01_compare_aponta_exatamente_os_casos_que_mudaram() {
    let dir = corpus_dir("t-eval-01");
    let mut broken = base_cases();
    broken[1].expect.read_status = Some(ReadStatus::Partial);
    let mut reshaped = base_cases();
    reshaped.pop();
    reshaped.push(case(
        "C-POL-02",
        "a.txt",
        ReadStatus::Unsupported,
        Format::Unknown,
    ));
    let mut wrong_hash = base_cases();
    wrong_hash[0].sha256 = Some("00".repeat(32));

    // (caso, manifesto antes, depois, mudanças esperadas, adicionados, removidos, regressão)
    type Case<'a> = (
        &'a str,
        Vec<CorpusCase>,
        Vec<CorpusCase>,
        Vec<(&'a str, ChangeKind)>,
        Vec<&'a str>,
        Vec<&'a str>,
        bool,
    );
    let cases: [Case; 5] = [
        (
            "rodadas-iguais-sem-mudanca",
            base_cases(),
            base_cases(),
            vec![],
            vec![],
            vec![],
            false,
        ),
        (
            "expectativa-quebrada-vira-regressao",
            base_cases(),
            broken.clone(),
            vec![("C-ZIP-01", ChangeKind::Regression)],
            vec![],
            vec![],
            true,
        ),
        (
            "expectativa-corrigida-vira-melhoria",
            broken,
            base_cases(),
            vec![("C-ZIP-01", ChangeKind::Improvement)],
            vec![],
            vec![],
            false,
        ),
        (
            "caso-adicionado-e-removido",
            base_cases(),
            reshaped,
            vec![],
            vec!["C-POL-02"],
            vec!["C-PE-01"],
            false,
        ),
        (
            "hash-divergente-nao-bate",
            base_cases(),
            wrong_hash,
            vec![("C-POL-01", ChangeKind::Regression)],
            vec![],
            vec![],
            true,
        ),
    ];
    for (name, before, after, changes, added, removed, regression) in cases {
        let a = eval::run(
            &write_manifest(&dir, "antes.json", before),
            Budget::default(),
            &Isolation::InProcess,
            &Engines::default(),
        )
        .unwrap_or_else(|e| panic!("T-EVAL-01/{name}: {e}"));
        let b = eval::run(
            &write_manifest(&dir, "depois.json", after),
            Budget::default(),
            &Isolation::InProcess,
            &Engines::default(),
        )
        .unwrap_or_else(|e| panic!("T-EVAL-01/{name}: {e}"));
        let cmp = eval::compare(&a, &b);
        let got: Vec<(&str, ChangeKind)> = cmp
            .changes
            .iter()
            .map(|c| (c.id.as_str(), c.kind.clone()))
            .collect();
        assert_eq!(got, changes, "T-EVAL-01/{name}: mudanças");
        assert_eq!(cmp.added, added, "T-EVAL-01/{name}: adicionados");
        assert_eq!(cmp.removed, removed, "T-EVAL-01/{name}: removidos");
        assert_eq!(
            cmp.has_regression(),
            regression,
            "T-EVAL-01/{name}: {:?}",
            cmp.regression_reasons
        );
        // A rodada de base tem 3 objetos de topo; só o ZIP vazio está completo.
        assert_eq!(
            a.summary.objects,
            a.cases.len(),
            "T-EVAL-01/{name}: objetos"
        );
        assert!(
            eval::render(&a, &b, &cmp).contains(if regression {
                "REGRESSÃO"
            } else {
                "sem regressão"
            }),
            "T-EVAL-01/{name}: veredito no texto"
        );
    }

    // Casos sobre ruído de medição, montados alterando uma rodada real (EXP-01).
    let base = eval::run(
        &write_manifest(&dir, "base.json", base_cases()),
        Budget::default(),
        &Isolation::InProcess,
        &Engines::default(),
    )
    .unwrap();
    let mut memory_only = base.clone();
    memory_only.cases[0].actual.peak_memory_bytes = Some(123);
    let mut slow = base.clone();
    slow.summary.p95_us += 1_000_000;
    let mut big_base = base.clone();
    big_base.summary.cases = eval::MIN_CASES_FOR_LATENCY;
    let mut big_slow = big_base.clone();
    big_slow.summary.p95_us += 1_000_000;
    // (caso, antes, depois, nº de mudanças, regressão, tem nota)
    type NoiseCase<'a> = (
        &'a str,
        &'a eval::RunRecord,
        eval::RunRecord,
        usize,
        bool,
        bool,
    );
    let noise: [NoiseCase; 3] = [
        (
            "memoria-variou-sem-mudanca",
            &base,
            memory_only,
            0,
            false,
            true,
        ),
        (
            "latencia-corpus-pequeno-ignorada",
            &base,
            slow,
            0,
            false,
            true,
        ),
        (
            "latencia-corpus-grande-avaliada",
            &big_base,
            big_slow,
            0,
            true,
            false,
        ),
    ];
    for (name, before, after, n_changes, regression, note) in noise {
        let cmp = eval::compare(before, &after);
        assert_eq!(cmp.changes.len(), n_changes, "T-EVAL-01/{name}: mudanças");
        assert_eq!(
            cmp.has_regression(),
            regression,
            "T-EVAL-01/{name}: regressão"
        );
        assert_eq!(!cmp.notes.is_empty(), note, "T-EVAL-01/{name}: nota");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn t_eval_02_corpus_init_registra_por_hash_sem_copiar() {
    let dir = std::env::temp_dir().join(format!("cerberus-t-eval-02-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let root = dir.join("mods");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("a.txt"), b"conteudo a").unwrap();
    std::fs::write(root.join("sub").join("b.bin"), b"conteudo b").unwrap();
    std::fs::write(root.join("sub").join("copia-de-a.txt"), b"conteudo a").unwrap();
    let manifest = dir.join("local").join("manifest.json");

    // (caso, ação antes de rodar, novos, cópias, total de casos depois)
    type Case<'a> = (&'a str, Box<dyn Fn()>, usize, usize, usize);
    let root_c = root.clone();
    let cases: [Case; 3] = [
        ("primeira-execucao-deduplica", Box::new(|| {}), 2, 1, 2),
        ("reexecucao-nao-duplica", Box::new(|| {}), 0, 3, 2),
        (
            "arquivo-novo-ganha-proximo-id",
            Box::new(move || std::fs::write(root_c.join("c.txt"), b"conteudo c").unwrap()),
            1,
            3,
            3,
        ),
    ];
    for (name, before, added, duplicates, total) in cases {
        before();
        let r = eval::corpus_init(&root, &manifest, Label::Benign, "teste sintético", None)
            .unwrap_or_else(|e| panic!("T-EVAL-02/{name}: {e}"));
        assert_eq!(
            (r.added, r.duplicates),
            (added, duplicates),
            "T-EVAL-02/{name}"
        );
        let m: Manifest = serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
        assert_eq!(m.cases.len(), total, "T-EVAL-02/{name}: casos");
        let ids: Vec<&str> = m.cases.iter().map(|c| c.id.as_str()).collect();
        let expected: Vec<String> = (1..=total).map(|n| format!("C-LOC-{n:04}")).collect();
        assert_eq!(ids, expected, "T-EVAL-02/{name}: IDs estáveis");
        assert!(
            m.cases
                .iter()
                .all(|c| c.sha256.is_some() && c.label == Label::Benign),
            "T-EVAL-02/{name}: hash e rótulo"
        );
    }
    // O manifesto aponta para os arquivos no lugar; nada é copiado para a pasta do corpus.
    let copied = std::fs::read_dir(manifest.parent().unwrap())
        .unwrap()
        .count();
    assert_eq!(copied, 1, "T-EVAL-02: só o manifesto na pasta do corpus");

    // Caso profundidade-zero-ignora-subpastas: só a própria pasta entra.
    let shallow = dir.join("raso.json");
    let r = eval::corpus_init(&root, &shallow, Label::Benign, "teste", Some(0)).unwrap();
    let m: Manifest = serde_json::from_slice(&std::fs::read(&shallow).unwrap()).unwrap();
    assert_eq!(r.added, 2, "T-EVAL-02/profundidade-zero-ignora-subpastas");
    assert!(
        m.cases.iter().all(|c| !c.path.contains("sub")),
        "T-EVAL-02/profundidade-zero-ignora-subpastas: subpasta registrada"
    );
    let _ = std::fs::remove_dir_all(dir);
}
