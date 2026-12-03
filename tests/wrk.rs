//! Área WRK — worker isolado. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! As falhas vêm de gatilhos por nome de arquivo que só existem em build de desenvolvimento
//! (`src/worker.rs`, módulo `chaos`). Conteúdo dos arquivos é texto ou ZIP vazio, inerte.

use std::path::{Path, PathBuf};

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::{ReadStatus, ScanReport};
use cerberus::scan::{Engines, Isolation, scan_paths_with};

const EMPTY_ZIP: &[u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

fn workdir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cerberus-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn worker() -> Isolation {
    Isolation::Worker(PathBuf::from(env!("CARGO_BIN_EXE_cerberus")))
}

fn scan(dir: &Path, files: &[(&str, &[u8])], budget: Budget) -> ScanReport {
    let paths: Vec<PathBuf> = files
        .iter()
        .map(|(name, content)| {
            let path = dir.join(name);
            std::fs::write(&path, content).unwrap();
            path
        })
        .collect();
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    scan_paths_with(&refs, budget, &worker(), &Engines::default())
}

#[test]
fn t_wrk_01_worker_respeita_tempo_memoria_e_processo_unico() {
    let dir = workdir("t-wrk-01");
    let short = Budget {
        max_item_ms: 500,
        ..Budget::default()
    };
    let small_memory = Budget {
        max_worker_memory: 256 * 1024 * 1024,
        ..Budget::default()
    };
    // (caso, arquivo, orçamento, status esperado, trecho da lacuna ou "" para nenhuma exigida)
    type Case<'a> = (&'a str, &'a str, Budget, ReadStatus, &'a str);
    let cases: [Case; 4] = [
        (
            "dorme-alem-do-prazo",
            "chaos-sleep.txt",
            short,
            ReadStatus::BudgetExceeded,
            "tempo",
        ),
        (
            "aloca-alem-da-memoria",
            "chaos-alloc.txt",
            small_memory,
            ReadStatus::BudgetExceeded,
            "memória",
        ),
        (
            "nao-cria-processo-filho",
            "chaos-spawn.txt",
            Budget::default(),
            ReadStatus::Unsupported,
            "",
        ),
        (
            "item-normal-registra-pico",
            "normal.txt",
            Budget::default(),
            ReadStatus::Unsupported,
            "",
        ),
    ];
    for (name, file, budget, status, fragment) in cases {
        let clock = std::time::Instant::now();
        let report = scan(&dir, &[(file, b"texto inerte")], budget);
        let root = &report.subjects[0];
        assert_eq!(root.read_status, status, "T-WRK-01/{name}: {:?}", root.gaps);
        assert!(
            fragment.is_empty() || root.gaps.iter().any(|g| g.contains(fragment)),
            "T-WRK-01/{name}: lacuna com '{fragment}', obtido {:?}",
            root.gaps
        );
        let stats = root
            .worker
            .as_ref()
            .unwrap_or_else(|| panic!("T-WRK-01/{name}: sem estatística do worker"));
        assert!(
            clock.elapsed().as_millis() < u128::from(budget.max_item_ms) + 10_000,
            "T-WRK-01/{name}: núcleo ficou preso"
        );
        if cfg!(windows) {
            let peak = stats.peak_memory_bytes.unwrap_or(0);
            assert!(peak > 0, "T-WRK-01/{name}: pico de memória ausente");
            assert!(
                peak <= budget.max_worker_memory,
                "T-WRK-01/{name}: pico {peak} acima do limite"
            );
        }
        if status == ReadStatus::Unsupported {
            assert_eq!(stats.exit_code, Some(0), "T-WRK-01/{name}: saída do worker");
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn t_wrk_02_falha_do_worker_fica_restrita_ao_item() {
    let dir = workdir("t-wrk-02");
    // Um único scan: cada falha atinge só o próprio item e os seguintes continuam.
    // (caso, arquivo, conteúdo, status esperado, trecho da lacuna)
    type Case<'a> = (&'a str, &'a str, &'a [u8], ReadStatus, &'a str);
    let cases: [Case; 5] = [
        (
            "worker-aborta",
            "chaos-abort.txt",
            b"texto inerte",
            ReadStatus::ParserError,
            "terminou com falha",
        ),
        (
            "resposta-invalida",
            "chaos-garbage.txt",
            b"texto inerte",
            ReadStatus::ParserError,
            "resposta do worker inválida",
        ),
        (
            "resposta-forjada",
            "chaos-forged.txt",
            b"texto inerte",
            ReadStatus::ParserError,
            "violou o contrato",
        ),
        (
            "item-seguinte-continua",
            "normal.zip",
            EMPTY_ZIP,
            ReadStatus::Complete,
            "",
        ),
        (
            "texto-seguinte-continua",
            "normal.txt",
            b"texto inerte",
            ReadStatus::Unsupported,
            "formato",
        ),
    ];
    let files: Vec<(&str, &[u8])> = cases.iter().map(|c| (c.1, c.2)).collect();
    let report = scan(&dir, &files, Budget::default());
    assert_eq!(
        report.subjects.len(),
        cases.len(),
        "T-WRK-02: um objeto por arquivo"
    );
    for (i, (name, _, content, status, fragment)) in cases.iter().enumerate() {
        let s = &report.subjects[i];
        assert_eq!(s.subject_id, format!("s{i}"), "T-WRK-02/{name}: ordem");
        assert_eq!(s.read_status, *status, "T-WRK-02/{name}: {:?}", s.gaps);
        assert!(
            fragment.is_empty() || s.gaps.iter().any(|g| g.contains(fragment)),
            "T-WRK-02/{name}: lacuna com '{fragment}', obtido {:?}",
            s.gaps
        );
        // O hash do topo vem do núcleo, nunca da resposta do worker.
        use sha2::{Digest, Sha256};
        assert_eq!(
            s.sha256.as_deref(),
            Some(format!("{:x}", Sha256::digest(content)).as_str()),
            "T-WRK-02/{name}: hash do núcleo"
        );
        assert!(s.worker.is_some(), "T-WRK-02/{name}: estatística do worker");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(windows)]
#[test]
fn t_wrk_03_worker_sem_acesso_a_arquivos_e_rede_do_usuario() {
    let dir = workdir("t-wrk-03");
    // Porta local aberta pelo teste: se o worker conectar, a rede não está negada.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let net_file = format!("chaos-net-{port}.txt");
    // (caso, arquivo, arquivo que não pode aparecer depois)
    type Case<'a> = (&'a str, &'a str, Option<&'a str>);
    let cases: [Case; 3] = [
        ("leitura-pelo-caminho-negada", "chaos-read.txt", None),
        (
            "escrita-na-pasta-do-usuario-negada",
            "chaos-write.txt",
            Some("chaos-write.escrito"),
        ),
        ("conexao-local-negada", &net_file, None),
    ];
    for (name, file, forbidden) in cases {
        // Controle positivo: o próprio teste, fora do contêiner, lê o arquivo normalmente.
        let report = scan(&dir, &[(file, b"texto inerte")], Budget::default());
        assert!(
            std::fs::read(dir.join(file)).is_ok(),
            "T-WRK-03/{name}: controle"
        );
        let root = &report.subjects[0];
        // Acesso negado → o worker segue e analisa normalmente; acesso concedido → sai com 6/7/8.
        assert_eq!(
            root.read_status,
            ReadStatus::Unsupported,
            "T-WRK-03/{name}: {:?}",
            root.gaps
        );
        assert_eq!(
            root.worker.as_ref().and_then(|w| w.exit_code),
            Some(0),
            "T-WRK-03/{name}: saída do worker"
        );
        if let Some(path) = forbidden {
            assert!(!dir.join(path).exists(), "T-WRK-03/{name}: arquivo criado");
        }
    }
    listener.set_nonblocking(true).unwrap();
    assert!(
        listener.accept().is_err(),
        "T-WRK-03/conexao-local-negada: conexão chegou"
    );

    // lpac-nega-todos-os-pacotes: arquivo que só "ALL APPLICATION PACKAGES" (S-1-15-2-1) pode
    // ler. Um AppContainer comum lê; o worker em LPAC não pode (ADR-009).
    let lpac = "chaos-read-lpac.txt";
    std::fs::write(dir.join(lpac), b"texto inerte").unwrap();
    let user = std::env::var("USERNAME").unwrap();
    let acl = std::process::Command::new("icacls")
        .arg(dir.join(lpac))
        .args(["/inheritance:r", "/grant:r", "*S-1-15-2-1:(R)", "/grant:r"])
        .arg(format!("{user}:(F)"))
        .output()
        .unwrap();
    assert!(acl.status.success(), "T-WRK-03/lpac: icacls {acl:?}");
    let report = scan(&dir, &[(lpac, b"texto inerte")], Budget::default());
    let root = &report.subjects[0];
    assert_eq!(
        root.worker.as_ref().and_then(|w| w.exit_code),
        Some(0),
        "T-WRK-03/lpac-nega-todos-os-pacotes: o worker leu o arquivo liberado a todos os pacotes"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn t_wrk_04_cancelamento_para_entre_arquivos_sem_relatorio_parcial() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use cerberus::scan::{Cancelled, scan_paths_cancellable};

    let dir = workdir("t-wrk-04");
    let paths: Vec<PathBuf> = (0..120)
        .map(|i| {
            let p = dir.join(format!("notas-{i}.txt"));
            std::fs::write(&p, format!("texto inerte {i}")).unwrap();
            p
        })
        .collect();
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    let run = |cancel: &AtomicBool| {
        scan_paths_cancellable(
            &refs,
            Budget::default(),
            &worker(),
            &Engines::default(),
            None,
            cancel,
        )
    };

    // pedido-antes: com o pedido já feito, nenhum arquivo é lido.
    assert_eq!(
        run(&AtomicBool::new(true)).err(),
        Some(Cancelled),
        "T-WRK-04/pedido-antes"
    );

    // sem-pedido: o mesmo relatório da análise comum (todos os arquivos).
    let full = run(&AtomicBool::new(false)).expect("T-WRK-04/sem-pedido");
    assert_eq!(
        full.subjects.len(),
        refs.len(),
        "T-WRK-04/sem-pedido-completo"
    );

    // latencia: pedido no meio da análise com o worker contido; mede do pedido até a volta.
    let mut waits = Vec::new();
    for delay_ms in [30u64, 60, 90, 120, 150, 180, 210, 240] {
        let cancel = Arc::new(AtomicBool::new(false));
        let asked = Arc::new(std::sync::Mutex::new(None));
        let (c, a) = (cancel.clone(), asked.clone());
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(delay_ms));
            *a.lock().unwrap() = Some(Instant::now());
            c.store(true, Ordering::Relaxed);
        });
        let result = run(&cancel);
        let returned = Instant::now();
        trigger.join().unwrap();
        assert_eq!(
            result.err(),
            Some(Cancelled),
            "T-WRK-04/cancelada-{delay_ms}ms"
        );
        let asked_at = asked.lock().unwrap().expect("pedido feito");
        waits.push(returned.saturating_duration_since(asked_at));
    }
    waits.sort();
    let p95 = waits[(waits.len() * 95).div_ceil(100) - 1];
    eprintln!("T-WRK-04 espera após o pedido: {waits:?}");
    assert!(
        p95 <= Duration::from_millis(500),
        "T-WRK-04/p95-ate-500ms: {waits:?}"
    );
}
