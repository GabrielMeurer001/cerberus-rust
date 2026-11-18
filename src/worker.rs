//! Worker de parsing em processo separado (ADR-002, F1b). O núcleo lê o arquivo e envia os bytes;
//! o worker só interpreta bytes recebidos pelo stdin e devolve objetos e evidências pelo stdout.
//! A resposta cruza fronteira de confiança e é validada antes de entrar no relatório.
//!
//! Contenção atual: Job Object com limite de memória, um único processo (sem filhos),
//! encerramento junto com o job e prazo de parede imposto pelo núcleo.
//! shortcut: sem AppContainer/LPAC; o worker não precisa de disco, mas o SO ainda não o impede de ler.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::domain::budget::{Budget, Collected, Expansion};
use crate::domain::contract::{ReadStatus, Subject, WorkerStats};
use crate::parsers::{analyze_object, classify_format};

/// Teto da resposta do worker; acima disso a resposta é descartada.
const MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_HEADER_BYTES: u64 = 1024 * 1024;
const MAX_STDERR_BYTES: u64 = 64 * 1024;

#[derive(Serialize, Deserialize)]
struct Request {
    subject: Subject,
    name: String,
    len: u64,
    budget: Budget,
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
    if request.len > request.budget.max_parse_bytes {
        return ExitCode::from(3);
    }
    let mut bytes = Vec::new();
    if (&mut stdin)
        .take(request.len)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 != request.len
    {
        return ExitCode::from(3);
    }

    #[cfg(debug_assertions)]
    chaos::trigger(&request.name);

    let mut out = Collected::default();
    analyze_object(
        request.subject,
        &request.name,
        &bytes,
        0,
        &request.budget,
        &mut Expansion::default(),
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
pub fn analyze_in_worker(
    exe: &Path,
    mut subject: Subject,
    name: &str,
    bytes: &[u8],
    budget: &Budget,
    out: &mut Collected,
) {
    let clock = Instant::now();
    let outcome = run_worker(exe, &subject, name, bytes, budget);
    let stats = WorkerStats {
        peak_memory_bytes: outcome.peak_memory,
        duration_ms: clock.elapsed().as_millis() as u64,
        exit_code: outcome.exit_code,
    };
    let response = match outcome.result {
        Ok(stdout) => serde_json::from_slice::<Collected>(&stdout)
            .map_err(|e| format!("resposta do worker inválida: {e}"))
            .and_then(|response| validate(&subject, response, budget)),
        Err(failure) => Err(failure),
    };
    match response {
        Ok(mut response) => {
            response.subjects[0].worker = Some(stats);
            out.subjects.append(&mut response.subjects);
            out.evidence.append(&mut response.evidence);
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

fn run_worker(exe: &Path, subject: &Subject, name: &str, bytes: &[u8], budget: &Budget) -> Outcome {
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
    }) {
        Ok(h) => h,
        Err(e) => return failed(format!("pedido ao worker não serializou: {e}")),
    };

    let mut command = Command::new(exe);
    command
        .arg("worker")
        .env_clear()
        .current_dir(std::env::temp_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Windows precisa de SystemRoot para carregar DLLs do sistema; nada mais é herdado.
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => return failed(format!("worker não iniciou: {}", e.kind())),
    };
    // O worker bloqueia lendo o stdin; ele só recebe bytes depois de estar no job.
    let job = match job::Job::confine(&child, budget.max_worker_memory) {
        Ok(job) => job,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return failed(format!(
                "isolamento do worker indisponível ({e}); conteúdo não analisado"
            ));
        }
    };

    let mut stdin = child.stdin.take().expect("stdin configurado");
    let payload = bytes.to_vec();
    let writer = std::thread::spawn(move || {
        // Falha de escrita significa worker encerrado; o status de saída explica o motivo.
        let _ = stdin
            .write_all(header.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .and_then(|_| stdin.write_all(&payload));
    });
    let stdout = child.stdout.take().expect("stdout configurado");
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take(MAX_RESPONSE_BYTES + 1).read_to_end(&mut buf);
        buf
    });
    let stderr = child.stderr.take().expect("stderr configurado");
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.take(MAX_STDERR_BYTES).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + Duration::from_millis(budget.max_item_ms);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() >= deadline => break None,
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(_) => break None,
        }
    };
    if status.is_none() {
        job.terminate();
        let _ = child.kill();
        let _ = child.wait();
    }
    let peak_memory = job.peak_memory();
    drop(job);
    let _ = writer.join();
    let stdout = reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();

    let exit_code = status.and_then(|s| s.code());
    let result = match status {
        None => Err(format!(
            "{LIMIT_PREFIX}: tempo de {} ms excedido; worker encerrado",
            budget.max_item_ms
        )),
        // shortcut: falha de alocação é reconhecida pela mensagem do runtime Rust; trocar por
        // notificação de violação do job se outro runtime entrar no worker.
        Some(s) if !s.success() && stderr.contains("memory allocation") => Err(format!(
            "{LIMIT_PREFIX}: memória de {} bytes excedida; worker encerrado",
            budget.max_worker_memory
        )),
        Some(s) if !s.success() => Err(format!(
            "worker terminou com falha (código {:?}); conteúdo não analisado",
            s.code()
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
fn validate(sent: &Subject, mut response: Collected, budget: &Budget) -> Result<Collected, String> {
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
    Ok(response)
}

#[cfg(windows)]
mod job {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        TerminateJobObject,
    };

    const INFO_LEN: u32 = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;

    /// Job Object anônimo que contém só o worker. Fechar o handle encerra o worker.
    pub struct Job(HANDLE);

    impl Job {
        pub fn confine(child: &Child, max_memory: u64) -> Result<Self, String> {
            // SAFETY: atributos e nome nulos criam um job anônimo; o handle retornado é verificado.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err(format!(
                    "CreateJobObjectW: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let job = Job(handle);
            // SAFETY: struct POD da API do Windows; zero é um valor inicial válido.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
                | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
            info.BasicLimitInformation.ActiveProcessLimit = 1;
            info.ProcessMemoryLimit = usize::try_from(max_memory).unwrap_or(usize::MAX);
            // SAFETY: ponteiro e tamanho correspondem à struct da classe JobObjectExtendedLimitInformation.
            let ok = unsafe {
                SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    INFO_LEN,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "SetInformationJobObject: {}",
                    std::io::Error::last_os_error()
                ));
            }
            // SAFETY: o handle do processo pertence a `child`, vivo durante a chamada.
            let ok = unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle() as HANDLE) };
            if ok == 0 {
                return Err(format!(
                    "AssignProcessToJobObject: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(job)
        }

        pub fn terminate(&self) {
            // SAFETY: handle válido enquanto `self` existe.
            unsafe { TerminateJobObject(self.0, 1) };
        }

        pub fn peak_memory(&self) -> Option<u64> {
            // SAFETY: struct POD; a API preenche até INFO_LEN bytes.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: ponteiro e tamanho correspondem à struct da classe consultada.
            let ok = unsafe {
                QueryInformationJobObject(
                    self.0,
                    JobObjectExtendedLimitInformation,
                    (&raw mut info).cast(),
                    INFO_LEN,
                    std::ptr::null_mut(),
                )
            };
            (ok != 0).then_some(info.PeakProcessMemoryUsed as u64)
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: handle criado por CreateJobObjectW e fechado uma única vez.
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(not(windows))]
mod job {
    //! shortcut: fora do Windows não há contenção de recursos; só o prazo do núcleo vale.
    use std::process::Child;

    pub struct Job;

    impl Job {
        pub fn confine(_child: &Child, _max_memory: u64) -> Result<Self, String> {
            Ok(Job)
        }
        pub fn terminate(&self) {}
        pub fn peak_memory(&self) -> Option<u64> {
            None
        }
    }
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
