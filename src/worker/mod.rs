//! Worker de parsing em processo separado (ADR-002, ADR-009). O núcleo lê o arquivo e envia os
//! bytes; o worker só interpreta bytes recebidos pelo stdin e devolve objetos e evidências pelo
//! stdout. A resposta cruza fronteira de confiança e é validada antes de entrar no relatório.
//! A contenção (AppContainer + Job Object) fica em `sandbox`; o prazo é imposto aqui.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::domain::budget::{Budget, Collected, ContentScanner, Expansion, MAX_FEATURE_VECTORS};
use crate::domain::contract::{Format, Indicator, ReadStatus, Subject, WorkerStats};
use crate::engines::yara::RuleSet;
use crate::parsers::pe_features::DIM;
use crate::parsers::{analyze_object, check_tree, classify_format};

pub(crate) mod sandbox;
use sandbox::Sandboxed;
pub use sandbox::remove_profile;

/// Teto da resposta do worker; acima disso a resposta é descartada.
const MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_HEADER_BYTES: u64 = 1024 * 1024;
const MAX_STDERR_BYTES: u64 = 64 * 1024;
/// Teto das regras compiladas enviadas ao worker.
const MAX_RULES_SERIALIZED: u64 = 256 * 1024 * 1024;

/// Cabeçalho do pedido; seguem `len` bytes do objeto e `rules_len` bytes de regras compiladas.
#[derive(Serialize, Deserialize)]
struct Request {
    subject: Subject,
    name: String,
    len: u64,
    budget: Budget,
    rules_id: Option<String>,
    rules_len: u64,
    /// Pasta privada do AppContainer para o extrator de RAR (ADR-013); sem ela, RAR vira lacuna.
    #[serde(default)]
    scratch: Option<std::path::PathBuf>,
    /// Extrair o vetor de features dos PEs (ADR-015); o núcleo pede só com modelo carregado.
    #[serde(default)]
    features: bool,
}

/// Lado do worker: lê um pedido do stdin, analisa e escreve a resposta no stdout.
pub fn serve() -> ExitCode {
    let mut stdin = BufReader::new(std::io::stdin().lock());
    let mut header = String::new();
    if (&mut stdin)
        .take(MAX_HEADER_BYTES)
        .read_line(&mut header)
        .is_err()
    {
        return ExitCode::from(3);
    }
    let Ok(request) = serde_json::from_str::<Request>(&header) else {
        return ExitCode::from(3);
    };
    if request.len > request.budget.max_parse_bytes || request.rules_len > MAX_RULES_SERIALIZED {
        return ExitCode::from(3);
    }
    let mut read_exact = |len: u64| {
        let mut buf = Vec::new();
        match (&mut stdin).take(len).read_to_end(&mut buf) {
            Ok(n) if n as u64 == len => Some(buf),
            _ => None,
        }
    };
    let (Some(bytes), Some(rules)) = (read_exact(request.len), read_exact(request.rules_len))
    else {
        return ExitCode::from(3);
    };
    let rule_set = match request.rules_id {
        Some(id) => match RuleSet::deserialize(id, &rules) {
            Ok(r) => Some(r),
            Err(_) => return ExitCode::from(3),
        },
        None => None,
    };
    let mut scanner = rule_set
        .as_ref()
        .map(|r| r.scanner(Duration::from_millis(request.budget.max_item_ms)));

    #[cfg(debug_assertions)]
    chaos::trigger(&request.name);

    let mut out = Collected::default();
    let mut rar = request
        .scratch
        .as_ref()
        .map(crate::rar::UnrarExtractor::new);
    let mut expansion = Expansion {
        scanner: scanner.as_mut().map(|s| s as &mut dyn ContentScanner),
        rar: rar
            .as_mut()
            .map(|r| r as &mut dyn crate::domain::budget::RarExtractor),
        features: request.features,
        ..Expansion::default()
    };
    analyze_object(
        request.subject,
        &request.name,
        &bytes,
        0,
        &request.budget,
        &mut expansion,
        &mut out,
    );
    let mut stdout = std::io::stdout().lock();
    let written = serde_json::to_writer(&mut stdout, &out)
        .map_err(std::io::Error::from)
        .and_then(|_| stdout.flush());
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(4),
    }
}

/// Lado do núcleo: analisa `bytes` no worker e registra o resultado validado em `out`.
/// Qualquer falha do worker vira status e lacuna do objeto; o núcleo segue para o próximo item.
#[allow(clippy::too_many_arguments)]
pub fn analyze_in_worker(
    exe: &Path,
    mut subject: Subject,
    name: &str,
    bytes: &[u8],
    budget: &Budget,
    rules: Option<&RuleSet>,
    features: bool,
    out: &mut Collected,
) {
    let clock = Instant::now();
    let outcome = run_worker(exe, &subject, name, bytes, budget, rules, features);
    let stats = WorkerStats {
        peak_memory_bytes: outcome.peak_memory,
        duration_ms: clock.elapsed().as_millis() as u64,
        exit_code: outcome.exit_code,
    };
    let response = match outcome.result {
        Ok(stdout) => parse_response(
            &subject,
            &stdout,
            budget,
            rules.map(RuleSet::engine_id),
            features,
        ),
        Err(failure) => Err(failure),
    };
    match response {
        Ok(mut response) => {
            response.subjects[0].worker = Some(stats);
            out.subjects.append(&mut response.subjects);
            out.evidence.append(&mut response.evidence);
            out.features.append(&mut response.features);
        }
        Err(gap) => {
            classify_format(&mut subject, name, bytes, out);
            subject.read_status = if gap.starts_with(LIMIT_PREFIX) {
                ReadStatus::BudgetExceeded
            } else {
                ReadStatus::ParserError
            };
            subject.gaps.push(gap);
            subject.worker = Some(stats);
            out.subjects.push(subject);
        }
    }
}

/// Lacunas com este prefixo indicam limite de recurso, não defeito de leitura.
const LIMIT_PREFIX: &str = "limite do worker";

struct Outcome {
    result: Result<Vec<u8>, String>,
    peak_memory: Option<u64>,
    exit_code: Option<i32>,
}

fn run_worker(
    exe: &Path,
    subject: &Subject,
    name: &str,
    bytes: &[u8],
    budget: &Budget,
    rules: Option<&RuleSet>,
    features: bool,
) -> Outcome {
    let failed = |gap: String| Outcome {
        result: Err(gap),
        peak_memory: None,
        exit_code: None,
    };
    let header = match serde_json::to_string(&Request {
        subject: subject.clone(),
        name: name.to_string(),
        len: bytes.len() as u64,
        budget: *budget,
        rules_id: rules.map(|r| r.engine_id().to_string()),
        rules_len: rules.map_or(0, |r| r.serialized().len() as u64),
        scratch: sandbox::scratch_dir().ok(),
        features,
    }) {
        Ok(h) => h,
        Err(e) => return failed(format!("pedido ao worker não serializou: {e}")),
    };
    // Sem contenção não há análise: o item fica sem exame em vez de rodar desprotegido.
    let mut child = match Sandboxed::spawn(exe, budget.max_worker_memory) {
        Ok(c) => c,
        Err(e) => {
            return failed(format!(
                "isolamento do worker indisponível ({e}); conteúdo não analisado"
            ));
        }
    };

    let mut stdin = std::mem::replace(&mut child.stdin, Box::new(std::io::sink()));
    let payload = bytes.to_vec();
    let rule_bytes = rules.map(|r| r.serialized().to_vec()).unwrap_or_default();
    let writer = std::thread::spawn(move || {
        // Falha de escrita significa worker encerrado; o código de saída explica o motivo.
        let _ = stdin
            .write_all(header.as_bytes())
            .and_then(|_| {
                stdin.write_all(
                    b"
",
                )
            })
            .and_then(|_| stdin.write_all(&payload))
            .and_then(|_| stdin.write_all(&rule_bytes));
    });
    let stdout = std::mem::replace(&mut child.stdout, Box::new(std::io::empty()));
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take(MAX_RESPONSE_BYTES + 1).read_to_end(&mut buf);
        buf
    });
    let stderr = std::mem::replace(&mut child.stderr, Box::new(std::io::empty()));
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.take(MAX_STDERR_BYTES).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + Duration::from_millis(budget.max_item_ms);
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(code)) => break Some(code),
            Ok(None) if Instant::now() >= deadline => break None,
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(_) => break None,
        }
    };
    if exit_code.is_none() {
        child.kill();
    }
    let peak_memory = child.peak_memory();
    drop(child);
    let _ = writer.join();
    let stdout = reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();

    let result = match exit_code {
        None => Err(format!(
            "{LIMIT_PREFIX}: tempo de {} ms excedido; worker encerrado",
            budget.max_item_ms
        )),
        // shortcut: falha de alocação é reconhecida pela mensagem do runtime Rust; trocar por
        // notificação de violação do job se outro runtime entrar no worker.
        Some(code) if code != 0 && stderr.contains("memory allocation") => Err(format!(
            "{LIMIT_PREFIX}: memória de {} bytes excedida; worker encerrado",
            budget.max_worker_memory
        )),
        Some(code) if code != 0 => Err(format!(
            "worker terminou com falha (código {code:#x}); conteúdo não analisado"
        )),
        Some(_) if stdout.len() as u64 > MAX_RESPONSE_BYTES => Err(format!(
            "resposta do worker acima de {MAX_RESPONSE_BYTES} bytes; descartada"
        )),
        Some(_) => Ok(stdout),
    };
    Outcome {
        result,
        peak_memory,
        exit_code,
    }
}

/// Confere a resposta do worker contra o pedido. O núcleo mantém identidade e hash do topo.
/// Interpreta e valida a saída do worker. Pública para fuzzing da fronteira (alvo `worker_response`).
/// `rules` é o identificador das regras enviadas, se houver: só ele pode aparecer como motor
/// aplicado e como origem de indicadores de padrão. `features` diz se vetores foram pedidos.
pub fn parse_response(
    sent: &Subject,
    stdout: &[u8],
    budget: &Budget,
    rules: Option<&str>,
    features: bool,
) -> Result<Collected, String> {
    serde_json::from_slice::<Collected>(stdout)
        .map_err(|e| format!("resposta do worker inválida: {e}"))
        .and_then(|response| validate(sent, response, budget, rules, features))
}

fn validate(
    sent: &Subject,
    mut response: Collected,
    budget: &Budget,
    rules: Option<&str>,
    features: bool,
) -> Result<Collected, String> {
    let fail = |why: &str| Err(format!("resposta do worker violou o contrato: {why}"));
    let Some(root) = response.subjects.first_mut() else {
        return fail("nenhum objeto");
    };
    if root.subject_id != sent.subject_id || root.parent_id.is_some() {
        return fail("objeto de topo diferente do pedido");
    }
    root.locator = sent.locator.clone();
    root.size = sent.size;
    root.sha256 = sent.sha256.clone();
    root.bytes_read = sent.bytes_read;
    root.worker = None;

    // Estágios são registrados pelo núcleo (ADR-017): um worker comprometido não os forja.
    if response.subjects.iter().any(|s| !s.stages.is_empty()) {
        return fail("estágio que só o núcleo registra");
    }
    if response.subjects.len() > budget.max_entries.saturating_add(1) {
        return fail("objetos acima do orçamento de entradas");
    }
    let child_prefix = format!("{}/", sent.subject_id);
    let locator_prefix = format!("{}!/", sent.locator);
    let mut ids = HashSet::new();
    for (i, s) in response.subjects.iter().enumerate() {
        if !ids.insert(s.subject_id.as_str()) {
            return fail("ID de objeto repetido");
        }
        if i == 0 {
            continue;
        }
        let parent_known = s.parent_id.as_deref().is_some_and(|p| ids.contains(p));
        if !s.subject_id.starts_with(&child_prefix)
            || !parent_known
            || !s.locator.starts_with(&locator_prefix)
            || s.worker.is_some()
        {
            return fail("objeto interno fora da árvore do pedido");
        }
    }
    if response
        .evidence
        .iter()
        .any(|e| !ids.contains(e.subject_id.as_str()))
    {
        return fail("evidência de objeto desconhecido");
    }
    // Motor aplicado e indicador de padrão só podem vir das regras enviadas; indicadores de
    // hash são exclusivos do núcleo.
    if response
        .subjects
        .iter()
        .flat_map(|s| &s.scanned_by)
        .any(|engine| Some(engine.as_str()) != rules)
    {
        return fail("motor aplicado diferente do enviado");
    }
    for e in &response.evidence {
        match e.indicator {
            None => {}
            Some(
                Indicator::SuspiciousPattern
                | Indicator::MaliciousPattern
                | Indicator::PackingPattern,
            ) if Some(e.origin.as_str()) == rules => {}
            Some(_) => return fail("indicador que o worker não pode emitir"),
        }
    }
    // Vetor só se pedido, um por PE conhecido, na dimensão do esquema e dentro do teto.
    if !features && !response.features.is_empty() {
        return fail("vetor de features não pedido");
    }
    if response.features.len() > MAX_FEATURE_VECTORS {
        return fail("vetores de features acima do teto");
    }
    let mut with_vector = HashSet::new();
    for f in &response.features {
        let is_pe = response
            .subjects
            .iter()
            .any(|s| s.subject_id == f.subject_id && s.format == Format::Pe);
        if !is_pe || !with_vector.insert(f.subject_id.as_str()) || f.values.len() != DIM {
            return fail("vetor de features inválido");
        }
    }
    // Também recusa objeto incompleto sem lacuna: lacuna oculta não entra no relatório.
    check_tree(&response, budget)
        .map_err(|why| format!("resposta do worker violou o contrato: {why}"))?;
    Ok(response)
}

/// Falhas provocadas só em build de desenvolvimento, para testar a fronteira (T-WRK-01/02).
#[cfg(debug_assertions)]
mod chaos {
    pub fn trigger(name: &str) {
        if name.contains("chaos-sleep") {
            std::thread::sleep(std::time::Duration::from_secs(120));
        } else if name.contains("chaos-alloc") {
            let block = vec![1u8; 4 * 1024 * 1024 * 1024];
            std::hint::black_box(block);
        } else if name.contains("chaos-abort") {
            std::process::abort();
        } else if name.contains("chaos-garbage") {
            print!("isto não é json");
            std::process::exit(0);
        } else if name.contains("chaos-forged") {
            print!(
                r#"{{"subjects":[{{"subject_id":"outro","parent_id":null,"locator":"x","size":null,"sha256":null,"format":"unknown","read_status":"complete","bytes_read":0,"gaps":[]}}],"evidence":[]}}"#
            );
            std::process::exit(0);
        } else if name.contains("chaos-read") {
            // O worker recebe os bytes pelo stdin; abrir o arquivo pelo caminho deve ser negado.
            if std::fs::read(name).is_ok() {
                std::process::exit(6);
            }
        } else if name.contains("chaos-write") {
            let target = std::path::Path::new(name).with_extension("escrito");
            if std::fs::write(target, b"x").is_ok() {
                std::process::exit(8);
            }
        } else if let Some(port) = name
            .split("chaos-net-")
            .nth(1)
            .and_then(|rest| rest.split('.').next())
            .and_then(|p| p.parse::<u16>().ok())
        {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let timeout = std::time::Duration::from_secs(2);
            // Em LPAC o Winsock nem inicializa e a std entra em pânico: também é rede negada.
            let connected = std::panic::catch_unwind(|| {
                std::net::TcpStream::connect_timeout(&addr, timeout).is_ok()
            });
            if connected.unwrap_or(false) {
                std::process::exit(7);
            }
        } else if name.contains("chaos-spawn") {
            // Com o limite de um processo no job, criar filho deve falhar.
            let spawned = std::env::current_exe()
                .and_then(|exe| std::process::Command::new(exe).arg("--help").spawn());
            if spawned.is_ok() {
                std::process::exit(5);
            }
        }
    }
}
