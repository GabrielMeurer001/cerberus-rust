//! Área TOOL — ferramentas externas contidas (ADR-016). Catálogo:
//! docs/06-Qualidade/Catalogo-de-Testes.md. Fixtures: a ferramenta falsa benigna de
//! examples/ferramenta_falsa.rs, ZIPs sintéticos e o binário benigno do próprio Cerberus.

mod common;

use std::path::{Path, PathBuf};

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::StageStatus;
use cerberus::scan::{Engines, Isolation, ToolSet, scan_paths_with, scan_paths_with_tools};
use cerberus::tools::{self, Installed, ToolSpec};
use common::{DEFLATED, STORED, own_binary, zip_of};
use sha2::{Digest, Sha256};

fn fake_tool() -> PathBuf {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_cerberus"));
    exe.parent()
        .unwrap()
        .join("examples")
        .join("ferramenta_falsa.exe")
}

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn spec(id: &str, args: &[&str], exe_sha256: &str) -> ToolSpec {
    ToolSpec {
        tool_id: id.into(),
        name: "Ferramenta falsa".into(),
        version: "1".into(),
        source_url: "https://exemplo.invalido/pacote.zip".into(),
        package_sha256: "0".repeat(64),
        exe: "ferramenta_falsa.exe".into(),
        exe_sha256: exe_sha256.into(),
        license: "MIT".into(),
        license_review: "teste".into(),
        supported_formats: vec!["pe".into()],
        schema_version: "die-json/4".into(),
        args: args.iter().map(|a| a.to_string()).collect(),
        timeout_ms: 5_000,
        max_output_bytes: 1024 * 1024,
        max_memory_bytes: 256 * 1024 * 1024,
        max_processes: 1,
        lpac: false,
        enabled: true,
        adapter: None,
        env: Default::default(),
    }
}

/// Pasta de ferramentas com a falsa instalada como `<id>-1`.
fn root_with_fake(name: &str, id: &str) -> (PathBuf, String) {
    let root = std::env::temp_dir().join(format!("cerberus-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dir = root.join(format!("{id}-1"));
    std::fs::create_dir_all(&dir).unwrap();
    let bytes = std::fs::read(fake_tool()).expect(
        "ferramenta falsa ausente: rode `cargo test` sem filtro ou `cargo build --examples` antes",
    );
    std::fs::write(dir.join("ferramenta_falsa.exe"), &bytes).unwrap();
    (root, sha(&bytes))
}

#[cfg(windows)]
#[test]
fn t_tool_01_ferramenta_contida_sem_acesso_e_com_limites() {
    let (root, hash) = root_with_fake("t-tool-01", "teste");
    // Arquivo do usuário fora da pasta da ferramenta, legível pela conta que roda o teste.
    let secret = root.join("segredo.txt");
    std::fs::write(&secret, b"dado sentinela inerte").unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let secret_arg = secret.display().to_string();

    // Controle negativo: fora do contêiner a mesma ferramenta lê o arquivo (código 6).
    let status = std::process::Command::new(fake_tool())
        .args(["le", "x", &secret_arg])
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(6),
        "T-TOOL-01/controle-negativo-le-fora"
    );
    let outside = |args: &[&str]| {
        std::process::Command::new(fake_tool())
            .args(args)
            .status()
            .unwrap()
            .code()
    };
    assert_eq!(
        outside(&["rede", "x", &port]),
        Some(7),
        "T-TOOL-01/controle-negativo-rede-fora"
    );
    assert_eq!(
        outside(&["filho", "x"]),
        Some(8),
        "T-TOOL-01/controle-negativo-filho-fora"
    );

    let input = b"MZ entrada inerte de 27 bytes";
    let mut lpac = spec("teste", &["eco", "{input}"], &hash);
    lpac.lpac = true;
    let mut wrong_hash = spec("teste", &["eco", "{input}"], &"0".repeat(64));
    wrong_hash.lpac = false;
    let mut missing = spec("teste", &["eco", "{input}"], &hash);
    missing.exe = "ausente.exe".into();
    let mut disabled = spec("teste", &["eco", "{input}"], &hash);
    disabled.enabled = false;
    let mut slow = spec("teste", &["dorme", "{input}"], &hash);
    slow.timeout_ms = 1_500;

    // (caso, ferramenta, estado esperado, trecho esperado no detalhe ou na saída)
    let cases: Vec<(&str, ToolSpec, StageStatus, String)> = vec![
        (
            "eco-em-lpac",
            lpac,
            StageStatus::Completed,
            format!("\"version\":\"{}\"", input.len()),
        ),
        (
            "eco-em-appcontainer",
            spec("teste", &["eco", "{input}"], &hash),
            StageStatus::Completed,
            "Falso".into(),
        ),
        (
            "nao-le-arquivo-do-usuario",
            spec("teste", &["le", "{input}", &secret_arg], &hash),
            StageStatus::Completed,
            "detects".into(),
        ),
        (
            "nao-conecta-no-loopback",
            spec("teste", &["rede", "{input}", &port], &hash),
            StageStatus::Completed,
            "detects".into(),
        ),
        (
            "nao-cria-processo",
            spec("teste", &["filho", "{input}"], &hash),
            StageStatus::Completed,
            "detects".into(),
        ),
        (
            "prazo-encerra",
            slow,
            StageStatus::BudgetExceeded,
            "prazo".into(),
        ),
        (
            "saida-acima-do-limite",
            spec("teste", &["inunda", "{input}"], &hash),
            StageStatus::Failed,
            "saída acima".into(),
        ),
        (
            "hash-divergente-nao-executa",
            wrong_hash,
            StageStatus::Failed,
            "diverge".into(),
        ),
        (
            "nao-instalada",
            missing,
            StageStatus::Unavailable,
            "não instalada".into(),
        ),
        (
            "desligada",
            disabled,
            StageStatus::Disabled,
            "desligada".into(),
        ),
    ];
    for (name, tool, expected, fragment) in &cases {
        let run = tools::run(tool, &root, input);
        let text = format!(
            "{} {}",
            run.detail.clone().unwrap_or_default(),
            String::from_utf8_lossy(&run.stdout)
        );
        assert_eq!(run.status, *expected, "T-TOOL-01/{name}: {text}");
        assert!(
            text.contains(fragment.as_str()),
            "T-TOOL-01/{name}: esperado '{fragment}', obtido {text}"
        );
    }

    // A cópia da entrada nunca fica na pasta privada, inclusive depois de prazo e falha.
    let scratch = tools::scratch_dir(&cases[0].1).unwrap();
    let prefix = format!("cerberus-entrada-{}-", std::process::id());
    let left: Vec<_> = std::fs::read_dir(&scratch)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .collect();
    assert!(left.is_empty(), "T-TOOL-01/rascunho-apagado: {left:?}");

    drop(listener);
    tools::remove_profiles(&[cases[0].1.clone()]).ok();
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn t_tool_02_instalacao_confere_hash_e_caminhos() {
    let root = std::env::temp_dir().join(format!("cerberus-t-tool-02-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let exe = b"MZ executavel ficticio".as_slice();
    let package = |entries: &[(&str, &[u8])], file: &str| {
        let entries: Vec<_> = entries.iter().map(|(n, c)| (*n, *c, DEFLATED)).collect();
        let bytes = zip_of(&entries);
        let path = root.join(file);
        std::fs::write(&path, &bytes).unwrap();
        (path, sha(&bytes))
    };
    let tool = |package_sha256: &str, exe_sha256: &str| ToolSpec {
        package_sha256: package_sha256.into(),
        ..spec("pacote", &[], exe_sha256)
    };
    let (good, good_sha) = package(
        &[("ferramenta_falsa.exe", exe), ("db/regras.txt", b"inerte")],
        "bom.zip",
    );
    let (dotdot, dotdot_sha) = package(
        &[("ferramenta_falsa.exe", exe), ("../fora.txt", b"x")],
        "pp.zip",
    );
    let (absolute, absolute_sha) = package(
        &[("ferramenta_falsa.exe", exe), ("C:/fora.txt", b"x")],
        "abs.zip",
    );
    let (no_exe, no_exe_sha) = package(&[("leia.txt", b"x")], "sem-exe.zip");

    // (caso, pacote, ferramenta, deve instalar, trecho do erro)
    type Case<'a> = (&'a str, &'a Path, ToolSpec, bool, &'a str);
    let cases: [Case; 7] = [
        ("pacote-valido", &good, tool(&good_sha, &sha(exe)), true, ""),
        (
            "reinstalar-substitui",
            &good,
            tool(&good_sha, &sha(exe)),
            true,
            "",
        ),
        (
            "hash-do-pacote-errado",
            &good,
            tool(&"1".repeat(64), &sha(exe)),
            false,
            "diverge",
        ),
        (
            "entrada-com-ponto-ponto",
            &dotdot,
            tool(&dotdot_sha, &sha(exe)),
            false,
            "inseguro",
        ),
        (
            "entrada-com-caminho-absoluto",
            &absolute,
            tool(&absolute_sha, &sha(exe)),
            false,
            "inseguro",
        ),
        (
            "executavel-ausente",
            &no_exe,
            tool(&no_exe_sha, &sha(exe)),
            false,
            "ausente",
        ),
        (
            "executavel-divergente",
            &good,
            tool(&good_sha, &"2".repeat(64)),
            false,
            "diverge",
        ),
    ];
    for (name, path, spec, ok, fragment) in cases {
        let _ = std::fs::remove_dir_all(tools::install_dir(&root, &spec));
        let result = tools::install(&root, &spec, path);
        assert_eq!(result.is_ok(), ok, "T-TOOL-02/{name}: {result:?}");
        if ok {
            assert_eq!(
                tools::installed(&root, &spec),
                Installed::Ready,
                "T-TOOL-02/{name}"
            );
            assert!(
                tools::install_dir(&root, &spec)
                    .join("db/regras.txt")
                    .is_file(),
                "T-TOOL-02/{name}: pasta"
            );
        } else {
            assert!(
                result.unwrap_err().contains(fragment),
                "T-TOOL-02/{name}: erro"
            );
            assert!(
                !tools::install_dir(&root, &spec).exists(),
                "T-TOOL-02/{name}: instalação parcial"
            );
        }
    }
    assert!(
        !std::env::temp_dir().join("fora.txt").exists(),
        "T-TOOL-02/nada-fora-da-pasta"
    );

    // Manifesto embutido: DiE fixado por hash, fora do LPAC só com a evidência do EXP-08.
    let embedded = tools::manifest();
    let die = embedded
        .iter()
        .find(|t| t.tool_id == "die")
        .expect("T-TOOL-02/die-no-manifesto");
    assert_eq!(die.version, "4.0.0", "T-TOOL-02/die-versao");
    assert!(!die.lpac, "T-TOOL-02/die-fora-do-lpac");
    assert!(
        tools::parse_manifest(r#"{"format":"outro","tools":[]}"#).is_err(),
        "T-TOOL-02/formato-desconhecido"
    );
    let bad_id = tools::MANIFEST.replace("\"tool_id\": \"die\"", "\"tool_id\": \"../die\"");
    assert!(
        tools::parse_manifest(&bad_id).is_err(),
        "T-TOOL-02/id-invalido"
    );
    std::fs::remove_dir_all(&root).ok();
}

#[cfg(windows)]
#[test]
fn t_tool_03_perfil_completo_registra_estagio_sem_mudar_avaliacao() {
    let (root, hash) = root_with_fake("t-tool-03", "die");
    let dir = std::env::temp_dir().join(format!(
        "cerberus-t-tool-03-arquivos-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let pe = own_binary();
    let files = [
        ("cerberus.exe", pe.clone()),
        ("pacote.zip", zip_of(&[("bin/tool.exe", &pe, STORED)])),
        ("leia.txt", b"texto inerte".to_vec()),
    ];
    let paths: Vec<PathBuf> = files
        .iter()
        .map(|(n, c)| {
            let p = dir.join(n);
            std::fs::write(&p, c).unwrap();
            p
        })
        .collect();
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    let worker = Isolation::Worker(PathBuf::from(env!("CARGO_BIN_EXE_cerberus")));
    let tools = ToolSet {
        profile: "personalizado",
        root: root.clone(),
        specs: vec![spec("die", &["eco", "{input}"], &hash)],
        smart: false,
        max_routed: 0,
    };
    let before = scan_paths_with(&refs, Budget::default(), &worker, &Engines::default());
    let after = scan_paths_with_tools(
        &refs,
        Budget::default(),
        &worker,
        &Engines::default(),
        Some(&tools),
    );
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&root).ok();

    let stage = |id: &str| {
        after
            .subjects
            .iter()
            .find(|s| s.subject_id == id)
            .and_then(|s| s.stages.iter().find(|r| r.stage == "die"))
            .map(|r| r.status)
    };
    // (caso, objeto, estado esperado)
    let cases = [
        (
            "pe-selecionado-concluido",
            "s0",
            Some(StageStatus::Completed),
        ),
        (
            "pe-dentro-do-zip-nao-aplicavel",
            "s1/0",
            Some(StageStatus::NotApplicable),
        ),
        ("zip-nao-aplicavel", "s1", Some(StageStatus::NotApplicable)),
        (
            "texto-nao-aplicavel",
            "s2",
            Some(StageStatus::NotApplicable),
        ),
    ];
    for (name, id, expected) in cases {
        assert_eq!(stage(id), expected, "T-TOOL-03/{name}");
    }
    let die: Vec<_> = after
        .evidence
        .iter()
        .filter(|e| e.origin == "die")
        .collect();
    assert_eq!(die.len(), 1, "T-TOOL-03/uma-evidencia-do-die");
    assert!(
        die[0].indicator.is_none(),
        "T-TOOL-03/evidencia-sem-indicador"
    );
    for (b, a) in before.findings.iter().zip(&after.findings) {
        assert_eq!(
            b.assessment, a.assessment,
            "T-TOOL-03/{}: shadow mudou a avaliação",
            a.subject_id
        );
    }
}

#[cfg(windows)]
#[test]
fn t_tool_04_perfil_inteligente_so_aprofunda_com_gatilho_e_teto() {
    let (root, hash) = root_with_fake("t-tool-04", "die");
    let dir = std::env::temp_dir().join(format!(
        "cerberus-t-tool-04-arquivos-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut second = common::minimal_pe64();
    second[0x300] = 1; // outro conteúdo, mesmo gatilho
    let files = [
        ("cerberus.exe", own_binary()),
        ("sem-imports.exe", common::minimal_pe64()),
        ("sem-imports-2.exe", second),
        ("leia.txt", b"texto inerte".to_vec()),
    ];
    let paths: Vec<PathBuf> = files
        .iter()
        .map(|(n, c)| {
            let p = dir.join(n);
            std::fs::write(&p, c).unwrap();
            p
        })
        .collect();
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    let worker = Isolation::Worker(PathBuf::from(env!("CARGO_BIN_EXE_cerberus")));
    let tools = ToolSet {
        profile: "personalizado",
        root: root.clone(),
        specs: vec![spec("die", &["eco", "{input}"], &hash)],
        smart: true,
        max_routed: 1,
    };
    let before = scan_paths_with(&refs, Budget::default(), &worker, &Engines::default());
    let after = scan_paths_with_tools(
        &refs,
        Budget::default(),
        &worker,
        &Engines::default(),
        Some(&tools),
    );
    // Orçamento de leitura menor que o binário: ele fica parcial e grande demais para a ferramenta.
    let small = Budget {
        max_parse_bytes: 64 * 1024,
        ..Budget::default()
    };
    let large = scan_paths_with_tools(
        &refs[..1],
        small,
        &worker,
        &Engines::default(),
        Some(&tools),
    );
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&root).ok();
    let large_stage = large.subjects[0]
        .stages
        .iter()
        .find(|r| r.stage == "die")
        .unwrap();
    assert_eq!(
        large_stage.status,
        StageStatus::BudgetExceeded,
        "T-TOOL-04/arquivo-acima-do-orcamento: {:?}",
        large_stage.detail
    );

    let stage = |id: &str| {
        after
            .subjects
            .iter()
            .find(|s| s.subject_id == id)
            .and_then(|s| s.stages.iter().find(|r| r.stage == "die"))
            .map(|r| (r.status, r.detail.clone().unwrap_or_default()))
            .unwrap_or_else(|| panic!("T-TOOL-04/{id}: sem estágio"))
    };
    // (caso, objeto, estado esperado, trecho do motivo)
    let cases = [
        (
            "pe-sem-gatilho-nao-aprofunda",
            "s0",
            StageStatus::NotApplicable,
            "nenhum gatilho",
        ),
        (
            "poucos-imports-aprofunda",
            "s1",
            StageStatus::Completed,
            "acionada por poucos imports",
        ),
        (
            "teto-do-perfil-esgotado",
            "s2",
            StageStatus::BudgetExceeded,
            "orçamento de 1",
        ),
        (
            "texto-nao-aplicavel",
            "s3",
            StageStatus::NotApplicable,
            "formato",
        ),
    ];
    for (name, id, status, fragment) in cases {
        let (got, detail) = stage(id);
        assert_eq!(got, status, "T-TOOL-04/{name}: {detail}");
        assert!(detail.contains(fragment), "T-TOOL-04/{name}: {detail}");
    }
    for (b, a) in before.findings.iter().zip(&after.findings) {
        assert_eq!(
            b.assessment, a.assessment,
            "T-TOOL-04/{}: roteador mudou a avaliação",
            a.subject_id
        );
    }
}

#[test]
fn t_tool_05_manifesto_recusa_ambiente_adaptador_e_cotas_fora_do_limite() {
    let manifest = |t: &ToolSpec| {
        serde_json::json!({ "format": "cerberus-tools/1", "tools": [t] }).to_string()
    };
    let base = || {
        let mut t = spec("floss", &["-j", "{input}"], &"a".repeat(64));
        t.env.insert("FLOSS_CACHE_ENABLE".into(), "0".into());
        t
    };
    assert!(
        tools::parse_manifest(&manifest(&base())).is_ok(),
        "T-TOOL-05/entrada-valida"
    );
    // (caso, alteração)
    type Change = fn(&mut ToolSpec);
    let cases: [(&str, Change); 8] = [
        ("variavel-fora-da-lista", |t| {
            t.env.insert("PATH".into(), "C:/x".into());
        }),
        ("viv-workspace-recusado", |t| {
            t.env.insert("FLOSS_LOAD_VIV_WORKSPACE".into(), "1".into());
        }),
        ("valor-com-espaco", |t| {
            t.env.insert("FLOSS_CACHE_ENABLE".into(), "0 1".into());
        }),
        ("adaptador-desconhecido", |t| {
            t.adapter = Some("ghidra".into())
        }),
        ("prazo-acima-de-180s", |t| t.timeout_ms = 180_001),
        ("saida-acima-de-16mib", |t| {
            t.max_output_bytes = 16 * 1024 * 1024 + 1
        }),
        ("memoria-acima-de-1gib", |t| {
            t.max_memory_bytes = 1024 * 1024 * 1024 + 1
        }),
        ("tres-processos", |t| t.max_processes = 3),
    ];
    for (name, change) in cases {
        let mut t = base();
        change(&mut t);
        assert!(
            tools::parse_manifest(&manifest(&t)).is_err(),
            "T-TOOL-05/{name}"
        );
    }
    // manifesto-embutido: o DiE real cabe nas cotas.
    assert!(
        !tools::manifest().is_empty(),
        "T-TOOL-05/manifesto-embutido"
    );
}

#[cfg(windows)]
#[test]
fn t_tool_05_capa_floss_e_ambiente_pela_sandbox() {
    let pe = common::minimal_pe64();
    // capa-regras-e-attack: nome, namespace e ATT&CK viram evidência em shadow, sem indicador.
    let (root, hash) = root_with_fake("t-tool-05-capa", "capa");
    let capa = spec("capa", &["capa", "{input}"], &hash);
    let (stage, evidence) = tools::tool_findings(&capa, &root, "s0", &pe);
    assert_eq!(
        stage.status,
        StageStatus::Completed,
        "T-TOOL-05/capa: {stage:?}"
    );
    assert_eq!(evidence.len(), 2, "T-TOOL-05/capa-duas-regras");
    assert!(
        evidence.iter().any(|e| e.description.contains("T1071.001")),
        "T-TOOL-05/capa-attack"
    );
    assert!(
        evidence.iter().all(|e| e.indicator.is_none()),
        "T-TOOL-05/capa-shadow"
    );

    // floss-so-contagens: as strings do binário nunca entram no relatório.
    let (root, hash) = root_with_fake("t-tool-05-floss", "floss");
    let floss = spec("floss", &["floss", "{input}"], &hash);
    let (stage, evidence) = tools::tool_findings(&floss, &root, "s0", &pe);
    assert_eq!(
        stage.status,
        StageStatus::Completed,
        "T-TOOL-05/floss: {stage:?}"
    );
    let text = &evidence[0].description;
    assert!(
        text.contains("1 strings decodificadas"),
        "T-TOOL-05/floss-contagem: {text}"
    );
    assert!(
        !text.contains("ignore") && !text.contains("segredo"),
        "T-TOOL-05/floss-sem-conteudo"
    );

    // ambiente-permitido: a variável do manifesto chega à ferramenta; sem ela, não existe.
    let (root, hash) = root_with_fake("t-tool-05-env", "capa");
    let mut with_env = spec(
        "capa",
        &["ambiente", "{input}", "FLOSS_CACHE_ENABLE"],
        &hash,
    );
    with_env.env.insert("FLOSS_CACHE_ENABLE".into(), "0".into());
    let (_, evidence) = tools::tool_findings(&with_env, &root, "s0", &pe);
    assert!(
        evidence[0].description.ends_with("(shadow): 0"),
        "T-TOOL-05/ambiente-chega: {}",
        evidence[0].description
    );
    with_env.env.clear();
    let (_, evidence) = tools::tool_findings(&with_env, &root, "s0", &pe);
    assert!(
        evidence[0].description.ends_with("(shadow): ausente"),
        "T-TOOL-05/sem-ambiente-extra"
    );
}
