//! Área CLI — ponta a ponta. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! Fixtures sintéticas e inertes: só os magic bytes de cada formato, nada executável.

mod common;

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

    // pasta-vira-arquivos: a pasta escolhida é trocada pelos arquivos dela, em ordem estável.
    let folder = dir.join("pasta");
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(folder.join("sub")).unwrap();
    std::fs::write(folder.join("b.txt"), b"texto inerte").unwrap();
    std::fs::write(folder.join("a.txt"), b"texto inerte").unwrap();
    std::fs::write(
        folder.join("sub").join("c.zip"),
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_cerberus"))
        .arg("scan")
        .arg(&folder)
        .output()
        .unwrap();
    let report = ScanReport::from_json(&String::from_utf8_lossy(&out.stdout)).unwrap();
    let names: Vec<String> = report
        .subjects
        .iter()
        .map(|s| {
            s.locator
                .replace('\\', "/")
                .rsplit("pasta/")
                .next()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(
        names,
        ["a.txt", "b.txt", "sub/c.zip"],
        "T-CLI-01/pasta-vira-arquivos"
    );

    // Processos simultâneos preparam o mesmo perfil AppContainer; nenhum pode perder o isolamento.
    let zip = paths[1].clone();
    let runs: Vec<_> = (0..16)
        .map(|_| {
            Command::new(env!("CARGO_BIN_EXE_cerberus"))
                .arg("scan")
                .arg(&zip)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for run in runs {
        let out = run.wait_with_output().unwrap();
        let report = ScanReport::from_json(&String::from_utf8(out.stdout).unwrap()).unwrap();
        let s = &report.subjects[0];
        assert_eq!(
            s.read_status,
            ReadStatus::Complete,
            "T-CLI-01/scans-simultaneos: lacunas {:?}",
            s.gaps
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

#[test]
fn t_cli_03_hashes_e_corpus_local_pela_cli() {
    let dir = workdir("t-cli-03");
    let mods = dir.join("mods");
    std::fs::create_dir_all(&mods).unwrap();
    let tool = b"MZ ferramenta sintetica inerte".as_slice();
    let readme = b"leia-me inerte".as_slice();
    std::fs::write(mods.join("tool.exe"), tool).unwrap();
    std::fs::write(mods.join("leia.txt"), readme).unwrap();
    let zip = common::zip_of(&[("pasta/tool.exe", tool, common::STORED)]);
    std::fs::write(mods.join("mod.zip"), &zip).unwrap();
    let list = dir.join("lista.json");
    let sha = |b: &[u8]| format!("{:x}", Sha256::digest(b));
    std::fs::write(
        &list,
        format!(
            r#"{{"name":"teste","version":"1","entries":[{{"sha256":"{}","verdict":"known_malicious"}},{{"sha256":"{}","verdict":"known_benign"}}]}}"#,
            sha(tool),
            sha(readme)
        ),
    )
    .unwrap();
    let bad_list = dir.join("ruim.json");
    std::fs::write(
        &bad_list,
        br#"{"name":"x","version":"1","entries":[{"sha256":"abc","verdict":"known_malicious"}]}"#,
    )
    .unwrap();

    let p = |name: &str| mods.join(name).to_string_lossy().into_owned();
    let (code, out) = cerberus(&[
        "scan",
        "--hashes",
        list.to_str().unwrap(),
        &p("tool.exe"),
        &p("mod.zip"),
        &p("leia.txt"),
    ]);
    assert_eq!(code, Some(0), "T-CLI-03/scan-com-lista");
    let report = ScanReport::from_json(&out).unwrap();
    let by_id = |id: &str| {
        let i = report
            .subjects
            .iter()
            .position(|s| s.subject_id == id)
            .unwrap();
        report.findings[i].assessment
    };
    // (caso, objeto, avaliação esperada)
    let expectations: [(&str, &str, Assessment); 4] = [
        (
            "arquivo-listado-e-ameaca",
            "s0",
            Assessment::ThreatIdentified,
        ),
        ("zip-que-entrega-ameaca", "s1", Assessment::ThreatIdentified),
        (
            "entrada-do-zip-listada",
            "s1/0",
            Assessment::ThreatIdentified,
        ),
        (
            "conhecido-benigno-sem-plano-completo",
            "s2",
            Assessment::Inconclusive,
        ),
    ];
    for (name, id, expected) in expectations {
        assert_eq!(by_id(id), expected, "T-CLI-03/{name}");
    }

    let manifest = dir.join("local").join("manifest.json");
    let runs = dir.join("runs");
    let (init, _) = cerberus(&[
        "corpus",
        "init",
        mods.to_str().unwrap(),
        "--out",
        manifest.to_str().unwrap(),
    ]);
    let (eval_code, run) = cerberus(&[
        "eval",
        manifest.to_str().unwrap(),
        "--out",
        runs.to_str().unwrap(),
        "--hashes",
        list.to_str().unwrap(),
    ]);
    // (caso, código obtido, esperado)
    let codes: [(&str, Option<i32>, Option<i32>); 4] = [
        ("corpus-init", init, Some(0)),
        ("eval-com-lista", eval_code, Some(0)),
        (
            "lista-invalida-sai-2",
            cerberus(&[
                "scan",
                "--hashes",
                bad_list.to_str().unwrap(),
                &p("leia.txt"),
            ])
            .0,
            Some(2),
        ),
        (
            "opcao-desconhecida-sai-2",
            cerberus(&["scan", "--nada", "x", &p("leia.txt")]).0,
            Some(2),
        ),
    ];
    for (name, got, expected) in codes {
        assert_eq!(got, expected, "T-CLI-03/{name}");
    }
    // Corpus rotulado benigno: ferramenta e zip sinalizados contam como falsos positivos.
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(run.trim()).unwrap()).unwrap();
    assert_eq!(
        record["summary"]["cases"], 3,
        "T-CLI-03/eval-com-lista: casos"
    );
    assert_eq!(
        record["summary"]["false_positives"], 2,
        "T-CLI-03/falsos-positivos-contados"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn t_cli_04_regras_yara_pelo_worker_contido() {
    let dir = workdir("t-cli-04");
    let rules = dir.join("regras.yar");
    std::fs::write(
        &rules,
        "rule marcador { strings: $a = \"marcador-suspeito\" condition: $a }\n",
    )
    .unwrap();
    let bad_rules = dir.join("ruim.yar");
    std::fs::write(&bad_rules, "rule quebrada { condition: ").unwrap();
    let empty_list = dir.join("lista.json");
    std::fs::write(
        &empty_list,
        br#"{"name":"vazia","version":"1","entries":[]}"#,
    )
    .unwrap();
    let pe = common::minimal_pe64();
    let zip = common::zip_of(&[
        ("mod/tool.exe", pe.as_slice(), common::DEFLATED),
        (
            "mod/script.txt",
            b"xx marcador-suspeito xx".as_slice(),
            common::DEFLATED,
        ),
    ]);
    std::fs::write(dir.join("mod.zip"), &zip).unwrap();
    std::fs::write(dir.join("limpo.exe"), &pe).unwrap();
    std::fs::write(dir.join("limpo.txt"), b"texto comum e completo").unwrap();
    let p = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let (rules_s, list_s) = (rules.to_str().unwrap(), empty_list.to_str().unwrap());

    let (code, out) = cerberus(&[
        "scan",
        "--rules",
        rules_s,
        "--hashes",
        list_s,
        &p("mod.zip"),
        &p("limpo.exe"),
        &p("limpo.txt"),
    ]);
    assert_eq!(code, Some(0), "T-CLI-04/scan-com-regras");
    let report = ScanReport::from_json(&out).unwrap();
    let find = |id: &str| {
        let i = report
            .subjects
            .iter()
            .position(|s| s.subject_id == id)
            .unwrap();
        (&report.subjects[i], &report.findings[i])
    };
    // (caso, objeto, avaliação esperada)
    let expectations: [(&str, &str, Assessment); 5] = [
        ("entrada-casa-no-worker", "s0/1", Assessment::Suspicious),
        (
            "zip-recebe-suspeita-da-entrada",
            "s0",
            Assessment::Suspicious,
        ),
        // PE lido por completo, hash e regras aplicados, nada casou: plano mínimo satisfeito.
        (
            "plano-minimo-completo-sem-sinal",
            "s1",
            Assessment::NoEvidenceDetected,
        ),
        (
            "pe-no-zip-sem-sinal",
            "s0/0",
            Assessment::NoEvidenceDetected,
        ),
        // Formato não reconhecido: regras sobre bytes que não entendemos não bastam para "limpo".
        (
            "formato-desconhecido-continua-inconclusivo",
            "s2",
            Assessment::Inconclusive,
        ),
    ];
    for (name, id, expected) in expectations {
        let (subject, finding) = find(id);
        assert_eq!(
            finding.assessment, expected,
            "T-CLI-04/{name}: {}",
            finding.reason
        );
        assert!(
            subject
                .scanned_by
                .iter()
                .any(|e| e.starts_with("yara-x:regras@")),
            "T-CLI-04/{name}: worker não registrou o motor"
        );
    }

    let (bad_code, _) = cerberus(&[
        "scan",
        "--rules",
        bad_rules.to_str().unwrap(),
        &p("limpo.txt"),
    ]);
    assert_eq!(bad_code, Some(2), "T-CLI-04/regras-invalidas-sai-2");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn t_cli_05_historico_pela_cli() {
    let dir = workdir("t-cli-05");
    let db = dir.join("historico.sqlite");
    let _ = std::fs::remove_file(&db);
    let zip = dir.join("mod.zip");
    let bytes = common::zip_of(&[("interno.zip", b"MZ\0\0", common::STORED)]);
    std::fs::write(&zip, &bytes).unwrap();
    let sha = format!("{:x}", Sha256::digest(&bytes));
    let (db_s, zip_s) = (db.to_str().unwrap(), zip.to_str().unwrap());

    // scan-grava: relatório no stdout e no histórico.
    let (code, scanned) = cerberus(&["scan", "--history", db_s, zip_s]);
    assert_eq!(code, Some(0), "T-CLI-05/scan-grava");
    let report = ScanReport::from_json(&scanned).unwrap();

    for (args, snapshot, empty) in [
        (vec![], true, false),
        (vec!["--after", "0"], false, false),
        (vec!["--after", "1"], false, true),
        (vec!["--after", "99"], true, false),
    ] {
        let mut command = vec!["history", "graph", db_s, &report.scan_id];
        command.extend(args);
        let (code, json) = cerberus(&command);
        assert_eq!(code, Some(0), "T-CLI-05/grafo-historico");
        let page: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(page["scan_id"], report.scan_id);
        assert_eq!(page["snapshot"], snapshot);
        assert_eq!(page["nodes"].as_array().unwrap().is_empty(), empty);
        if snapshot && !empty {
            let labels: Vec<&str> = page["relations"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|r| r["label"].as_str())
                .collect();
            for expected in ["contém", "observado em", "sustenta"] {
                assert!(
                    labels.contains(&expected),
                    "T-CLI-05/relacao-{expected}-presente"
                );
            }
        }
    }
    // show-devolve-o-mesmo-relatorio
    let (code, shown) = cerberus(&["history", "show", db_s, &report.scan_id]);
    assert_eq!(code, Some(0), "T-CLI-05/show");
    assert_eq!(
        ScanReport::from_json(&shown).unwrap(),
        report,
        "T-CLI-05/show"
    );

    // list-resume: uma linha com o arquivo selecionado e a avaliação gravada.
    let (code, listed) = cerberus(&["history", "list", db_s]);
    assert_eq!(code, Some(0), "T-CLI-05/list-resume");
    let rows: serde_json::Value = serde_json::from_str(&listed).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1, "T-CLI-05/list-resume");
    assert_eq!(
        rows[0]["scan_id"],
        report.scan_id.as_str(),
        "T-CLI-05/list-resume"
    );
    assert_eq!(
        rows[0]["files"][0]["sha256"],
        sha.as_str(),
        "T-CLI-05/list-resume"
    );

    // hash-encontra
    let (code, seen) = cerberus(&["history", "hash", db_s, &sha]);
    assert_eq!(code, Some(0), "T-CLI-05/hash-encontra");
    let seen: serde_json::Value = serde_json::from_str(&seen).unwrap();
    assert_eq!(
        seen[0]["scan_id"],
        report.scan_id.as_str(),
        "T-CLI-05/hash-encontra"
    );

    // Recusas: (caso, argumentos, código esperado).
    let missing = dir.join("nao-existe.sqlite");
    let missing_s = missing.to_str().unwrap();
    let cases: [(&str, Vec<&str>, i32); 4] = [
        (
            "show-inexistente",
            vec!["history", "show", db_s, "scan-nao-existe"],
            1,
        ),
        ("hash-invalido", vec!["history", "hash", db_s, "abc"], 2),
        (
            "limite-invalido",
            vec!["history", "list", db_s, "--limit", "0"],
            2,
        ),
        ("banco-inexistente", vec!["history", "list", missing_s], 2),
    ];
    for (name, args, expected) in cases {
        assert_eq!(cerberus(&args).0, Some(expected), "T-CLI-05/{name}");
    }
    assert!(
        !missing.exists(),
        "T-CLI-05/banco-inexistente: consulta criou o banco"
    );

    // banco-alheio-no-scan: o relatório sai mesmo assim; só o código de saída acusa.
    let foreign = dir.join("alheio.sqlite");
    let _ = std::fs::remove_file(&foreign);
    rusqlite::Connection::open(&foreign)
        .unwrap()
        .execute_batch("CREATE TABLE contatos (nome TEXT)")
        .unwrap();
    let (code, out) = cerberus(&["scan", "--history", foreign.to_str().unwrap(), zip_s]);
    assert_eq!(code, Some(2), "T-CLI-05/banco-alheio-no-scan");
    assert!(
        ScanReport::from_json(&out).is_ok(),
        "T-CLI-05/banco-alheio-no-scan: sem relatório"
    );
}

#[test]
fn t_cli_06_perfis_e_modelos_instalados() {
    let dir = workdir("t-cli-06");
    let _ = std::fs::remove_dir_all(&dir);
    let local = dir.join("local");
    std::fs::create_dir_all(&local).unwrap();
    let run = |args: &[&str]| -> (Option<i32>, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_cerberus"))
            .args(args)
            .env("LOCALAPPDATA", &local)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ml");
    let copy_to = |name: &str| -> PathBuf {
        let d = dir.join(name);
        std::fs::create_dir_all(&d).unwrap();
        for f in ["modelo.json", "modelo.txt"] {
            std::fs::copy(fixture.join(f), d.join(f)).unwrap();
        }
        d.join("modelo.json")
    };

    // instala-e-lista: o modelo sintético vai para LOCALAPPDATA e aparece em shadow.
    let manifest = copy_to("sintetico");
    let (code, _, err) = run(&["models", "install", manifest.to_str().unwrap()]);
    assert_eq!(code, Some(0), "T-CLI-06/instala: {err}");
    let installed = local.join("Cerberus").join("models").join("sintetico");
    assert!(
        installed.join("manifest.json").is_file(),
        "T-CLI-06/instala-copia"
    );
    let (code, out, _) = run(&["models", "list"]);
    assert_eq!(code, Some(0), "T-CLI-06/lista");
    assert!(
        out.contains("pe64\tlightgbm:fixture-sintetica@") && out.contains("shadow"),
        "T-CLI-06/lista-shadow: {out}"
    );

    // ja-instalado e dominio-repetido: nunca sobrescreve nem carrega dois boosters do domínio.
    let (code, _, _) = run(&["models", "install", manifest.to_str().unwrap()]);
    assert_eq!(code, Some(2), "T-CLI-06/ja-instalado");
    let other = copy_to("outro");
    let (code, _, err) = run(&["models", "install", other.to_str().unwrap()]);
    assert_eq!(code, Some(2), "T-CLI-06/dominio-repetido");
    assert!(
        err.contains("domínio"),
        "T-CLI-06/dominio-repetido-motivo: {err}"
    );

    // booster-adulterado e booster-fora-da-pasta: recusados antes de copiar.
    let tampered = copy_to("adulterado");
    std::fs::write(tampered.with_file_name("modelo.txt"), b"tree\n").unwrap();
    let (code, _, _) = run(&["models", "install", tampered.to_str().unwrap()]);
    assert_eq!(code, Some(2), "T-CLI-06/booster-adulterado");
    let escape = copy_to("fuga");
    let text = std::fs::read_to_string(&escape)
        .unwrap()
        .replace("\"modelo.txt\"", "\"..\\sintetico\\modelo.txt\"");
    std::fs::write(&escape, text).unwrap();
    let (code, _, _) = run(&["models", "install", escape.to_str().unwrap()]);
    assert_eq!(code, Some(2), "T-CLI-06/booster-fora-da-pasta");
    assert!(
        !local.join("Cerberus/models/fuga").exists()
            && !local.join("Cerberus/models/adulterado").exists(),
        "T-CLI-06/recusado-sem-rastro"
    );

    // instalado-adulterado: a lista falha em vez de carregar só parte.
    std::fs::write(installed.join("modelo.txt"), b"tree\n").unwrap();
    let (code, _, _) = run(&["models", "list"]);
    assert_eq!(code, Some(2), "T-CLI-06/instalado-adulterado");

    // perfis: relatório traz o perfil; combinações inválidas recusadas.
    let sample = dir.join("amostra.txt");
    std::fs::write(&sample, b"texto inerte").unwrap();
    let (code, out, _) = run(&["scan", sample.to_str().unwrap()]);
    assert_eq!(code, Some(0), "T-CLI-06/perfil-padrao");
    let report = ScanReport::from_json(&out).unwrap();
    assert_eq!(
        report.profile.as_deref(),
        Some("rapido"),
        "T-CLI-06/perfil-no-relatorio"
    );
    for (case, args) in [
        ("perfil-desconhecido", vec!["--profile", "turbo"]),
        (
            "tools-sem-personalizado",
            vec!["--profile", "completo", "--tools", "die"],
        ),
        (
            "tools-fora-do-manifesto",
            vec!["--profile", "personalizado", "--tools", "nao-existe"],
        ),
    ] {
        let mut full = vec!["scan"];
        full.extend(args);
        full.push(sample.to_str().unwrap());
        let (code, _, _) = run(&full);
        assert_eq!(code, Some(2), "T-CLI-06/{case}");
    }
}
