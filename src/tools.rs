//! Ferramentas externas contidas (ADR-016). Cada ferramenta roda em processo próprio, num perfil
//! AppContainer só dela, com executável conferido pelo SHA-256 do manifesto antes de cada execução.
//! A entrada é uma cópia na pasta privada do contêiner, apagada ao final; o original nunca é
//! entregue nem alterado. Ferramenta ausente ou com falha vira estágio tipado (ADR-017), e a
//! análise básica segue.

use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::domain::contract::{Evidence, EvidenceCategory, StageRecord, StageStatus};
use crate::parsers::die;
use crate::worker::sandbox::{self, Launch, Sandboxed};

/// Manifesto revisado das ferramentas aceitas, embutido no binário: trocar versão ou hash exige
/// nova release do Cerberus, nunca um arquivo baixado.
pub const MANIFEST: &str = include_str!("../tools/binarios/manifesto.json");
const MANIFEST_FORMAT: &str = "cerberus-tools/1";
const MAX_STDERR_BYTES: u64 = 64 * 1024;
/// Maior pacote aceito na instalação e maior conteúdo expandido.
const MAX_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_INSTALLED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_PACKAGE_ENTRIES: usize = 20_000;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ToolSpec {
    pub tool_id: String,
    pub name: String,
    pub version: String,
    pub source_url: String,
    pub package_sha256: String,
    pub exe: String,
    pub exe_sha256: String,
    pub license: String,
    pub license_review: String,
    pub supported_formats: Vec<String>,
    pub schema_version: String,
    /// Argumentos fixos; `{input}` vira o caminho da cópia na pasta privada.
    pub args: Vec<String>,
    pub timeout_ms: u64,
    pub max_output_bytes: u64,
    pub max_memory_bytes: u64,
    pub max_processes: u32,
    /// Roda em LPAC (padrão). `false` só com evidência do EXP-08 de que a ferramenta não carrega.
    #[serde(default = "yes")]
    pub lpac: bool,
    pub enabled: bool,
    /// Leitor da saída (`die`, `capa`, `floss`); ausente, vale o `tool_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter: Option<String>,
    /// Variáveis extras para a ferramenta, só da lista permitida (`ENV_ALLOWED`).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub env: std::collections::BTreeMap<String, String>,
}

impl ToolSpec {
    pub fn adapter(&self) -> &str {
        self.adapter.as_deref().unwrap_or(&self.tool_id)
    }
}

/// Leitores de saída que o núcleo conhece.
pub const ADAPTERS: [&str; 3] = ["die", "capa", "floss"];
/// Variáveis que um manifesto pode pedir. `FLOSS_CACHE_ENABLE=0` evita cache fora da pasta
/// privada; nada que carregue código (`*_LOAD_VIV_WORKSPACE`) ou mude o ambiente-base entra.
pub const ENV_ALLOWED: [&str; 1] = ["FLOSS_CACHE_ENABLE"];
/// Cotas máximas de qualquer ferramenta (H5, provisórias): prazo, saída, memória e processos.
pub const MAX_TOOL_TIMEOUT_MS: u64 = 180_000;
pub const MAX_TOOL_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_TOOL_MEMORY_BYTES: u64 = 1024 * 1024 * 1024;
/// Dois processos: executáveis PyInstaller onefile (capa, FLOSS) se reexecutam uma vez.
pub const MAX_TOOL_PROCESSES: u32 = 2;

/// Confere adaptador, variáveis e cotas de uma entrada. Erro diz o primeiro problema.
fn check_spec(t: &ToolSpec) -> Result<(), String> {
    if !ADAPTERS.contains(&t.adapter()) {
        return Err(format!("adaptador {} desconhecido", t.adapter()));
    }
    for (key, value) in &t.env {
        let value_ok = !value.is_empty()
            && value.len() <= 64
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        if !ENV_ALLOWED.contains(&key.as_str()) || !value_ok {
            return Err(format!("variável {key} fora da lista permitida"));
        }
    }
    if t.timeout_ms == 0 || t.timeout_ms > MAX_TOOL_TIMEOUT_MS {
        return Err(format!("prazo fora de 1..={MAX_TOOL_TIMEOUT_MS} ms"));
    }
    if t.max_output_bytes == 0 || t.max_output_bytes > MAX_TOOL_OUTPUT_BYTES {
        return Err(format!("saída fora de 1..={MAX_TOOL_OUTPUT_BYTES} bytes"));
    }
    if t.max_memory_bytes == 0 || t.max_memory_bytes > MAX_TOOL_MEMORY_BYTES {
        return Err(format!("memória fora de 1..={MAX_TOOL_MEMORY_BYTES} bytes"));
    }
    if t.max_processes == 0 || t.max_processes > MAX_TOOL_PROCESSES {
        return Err(format!("processos fora de 1..={MAX_TOOL_PROCESSES}"));
    }
    Ok(())
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
struct Manifest {
    format: String,
    tools: Vec<ToolSpec>,
}

/// Lê um manifesto e recusa formato desconhecido, ID inválido e hash fora do padrão.
pub fn parse_manifest(source: &str) -> Result<Vec<ToolSpec>, String> {
    let manifest: Manifest =
        serde_json::from_str(source).map_err(|e| format!("manifesto de ferramentas: {e}"))?;
    if manifest.format != MANIFEST_FORMAT {
        return Err(format!(
            "manifesto de ferramentas: formato {} não suportado",
            manifest.format
        ));
    }
    let hex64 = |h: &str| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit());
    for t in &manifest.tools {
        let id_ok = !t.tool_id.is_empty()
            && t.tool_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !id_ok || !hex64(&t.package_sha256) || !hex64(&t.exe_sha256) || !plain_name(&t.exe) {
            return Err(format!(
                "manifesto de ferramentas: entrada {} inválida",
                t.tool_id
            ));
        }
        check_spec(t)
            .map_err(|e| format!("manifesto de ferramentas: entrada {}: {e}", t.tool_id))?;
    }
    Ok(manifest.tools)
}

/// Ferramentas do manifesto embutido.
pub fn manifest() -> Vec<ToolSpec> {
    parse_manifest(MANIFEST).expect("manifesto embutido é validado pelos testes")
}

/// Pasta das ferramentas instaladas pelo usuário (`%LOCALAPPDATA%\Cerberus\tools`).
pub fn default_root() -> Result<PathBuf, String> {
    std::env::var_os("LOCALAPPDATA")
        .map(|base| PathBuf::from(base).join("Cerberus").join("tools"))
        .ok_or_else(|| "LOCALAPPDATA indefinida; não há onde instalar ferramentas".to_string())
}

pub fn install_dir(root: &Path, spec: &ToolSpec) -> PathBuf {
    root.join(format!("{}-{}", spec.tool_id, spec.version))
}

/// Perfil AppContainer próprio da ferramenta.
pub fn profile(spec: &ToolSpec) -> String {
    format!("Cerberus.Tool.{}", spec.tool_id)
}

/// Pasta privada do contêiner da ferramenta, onde fica a cópia da entrada.
pub fn scratch_dir(spec: &ToolSpec) -> Result<PathBuf, String> {
    sandbox::scratch_dir_of(&profile(spec))
}

/// Remove o perfil AppContainer de cada ferramenta do manifesto.
pub fn remove_profiles(specs: &[ToolSpec]) -> Result<(), String> {
    specs
        .iter()
        .try_for_each(|s| sandbox::remove_profile_named(&profile(s)))
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn plain_name(name: &str) -> bool {
    let mut parts = Path::new(name).components();
    matches!(parts.next(), Some(Component::Normal(_))) && parts.next().is_none()
}

/// Caminho relativo seguro dentro da pasta de instalação: sem raiz, unidade, `..` nem `.`.
fn safe_relative(name: &str) -> Option<PathBuf> {
    let path = Path::new(name);
    let ok = !name.is_empty()
        && !name.contains(':')
        && path.components().all(|c| matches!(c, Component::Normal(_)));
    ok.then(|| path.to_path_buf())
}

/// Instala o pacote oficial: confere o SHA-256 contra o manifesto, extrai numa pasta provisória
/// com o leitor de ZIP próprio, confere o executável e só então troca a pasta definitiva.
pub fn install(root: &Path, spec: &ToolSpec, package: &Path) -> Result<PathBuf, String> {
    let size = std::fs::metadata(package)
        .map_err(|e| format!("pacote {}: {}", package.display(), e.kind()))?
        .len();
    if size > MAX_PACKAGE_BYTES {
        return Err(format!("pacote acima de {MAX_PACKAGE_BYTES} bytes"));
    }
    let bytes = std::fs::read(package)
        .map_err(|e| format!("pacote {}: {}", package.display(), e.kind()))?;
    let digest = sha256_hex(&bytes);
    if digest != spec.package_sha256 {
        return Err(format!(
            "SHA-256 do pacote ({digest}) diverge do manifesto ({}); nada instalado",
            spec.package_sha256
        ));
    }
    let entries = crate::parsers::zip::entries(&bytes, MAX_PACKAGE_ENTRIES, MAX_INSTALLED_BYTES)?;
    let mut files = Vec::with_capacity(entries.len());
    for (name, content) in entries {
        let relative = safe_relative(&name)
            .ok_or_else(|| format!("entrada com caminho inseguro no pacote: {name}"))?;
        files.push((relative, content));
    }
    let exe = files
        .iter()
        .find(|(p, _)| p == Path::new(&spec.exe))
        .ok_or_else(|| format!("{} ausente no pacote", spec.exe))?;
    if sha256_hex(&exe.1) != spec.exe_sha256 {
        return Err(format!("{} diverge do manifesto; nada instalado", spec.exe));
    }

    let target = install_dir(root, spec);
    let staging = root.join(format!(".{}-{}.parcial", spec.tool_id, spec.version));
    let io = |what: &str, e: std::io::Error| format!("{what}: {}", e.kind());
    if staging.exists() {
        std::fs::remove_dir_all(&staging).map_err(|e| io("pasta provisória", e))?;
    }
    let written = (|| {
        for (relative, content) in &files {
            let path = staging.join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| io("criar pasta", e))?;
            }
            std::fs::write(&path, content).map_err(|e| io("gravar arquivo", e))?;
        }
        if target.exists() {
            std::fs::remove_dir_all(&target).map_err(|e| io("remover versão anterior", e))?;
        }
        std::fs::rename(&staging, &target).map_err(|e| io("ativar instalação", e))
    })();
    if written.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    written.map(|()| target)
}

/// Estado de uma ferramenta na pasta de instalação.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installed {
    Missing,
    Ready,
    HashMismatch,
}

pub fn installed(root: &Path, spec: &ToolSpec) -> Installed {
    match std::fs::read(install_dir(root, spec).join(&spec.exe)) {
        Err(_) => Installed::Missing,
        Ok(bytes) if sha256_hex(&bytes) == spec.exe_sha256 => Installed::Ready,
        Ok(_) => Installed::HashMismatch,
    }
}

/// Resultado de uma execução: estado tipado e, se concluída, a saída integral.
#[derive(Debug)]
pub struct ToolRun {
    pub status: StageStatus,
    pub detail: Option<String>,
    pub stdout: Vec<u8>,
    pub duration_ms: u64,
}

impl ToolRun {
    fn stop(status: StageStatus, detail: String) -> Self {
        Self {
            status,
            detail: Some(detail),
            stdout: Vec::new(),
            duration_ms: 0,
        }
    }
}

/// Cópia da entrada na pasta privada; apagada ao sair de escopo, inclusive em erro.
struct Draft(PathBuf);

impl Drop for Draft {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Executa a ferramenta contida sobre `bytes` e devolve o estado e a saída.
pub fn run(spec: &ToolSpec, root: &Path, bytes: &[u8]) -> ToolRun {
    if !spec.enabled {
        return ToolRun::stop(StageStatus::Disabled, "desligada no manifesto".into());
    }
    let dir = install_dir(root, spec);
    let exe = dir.join(&spec.exe);
    match installed(root, spec) {
        Installed::Missing => {
            return ToolRun::stop(
                StageStatus::Unavailable,
                format!(
                    "não instalada; use cerberus tools install {} <pacote oficial>",
                    spec.tool_id
                ),
            );
        }
        Installed::HashMismatch => {
            return ToolRun::stop(
                StageStatus::Failed,
                format!("{} diverge do manifesto; não executada", spec.exe),
            );
        }
        Installed::Ready => {}
    }
    let profile = profile(spec);
    let scratch = match sandbox::scratch_dir_of(&profile) {
        Ok(s) => s,
        Err(e) => {
            return ToolRun::stop(
                StageStatus::Unavailable,
                format!("isolamento indisponível ({e}); não executada"),
            );
        }
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let draft = Draft(scratch.join(format!(
        "cerberus-entrada-{}-{}.bin",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    if let Err(e) = std::fs::File::create(&draft.0).and_then(|mut f| f.write_all(bytes)) {
        return ToolRun::stop(
            StageStatus::Failed,
            format!("cópia da entrada na pasta privada falhou: {}", e.kind()),
        );
    }
    let input = draft.0.display().to_string();
    let args: Vec<String> = spec
        .args
        .iter()
        .map(|a| a.replace("{input}", &input))
        .collect();
    let clock = Instant::now();
    // Sem contenção não há execução: a ferramenta fica indisponível em vez de rodar aberta.
    let mut child = match Sandboxed::launch(&Launch {
        profile: &profile,
        exe: &exe,
        args: &args,
        grant: &dir,
        max_memory: spec.max_memory_bytes,
        max_processes: spec.max_processes,
        lpac: spec.lpac,
        env: &spec.env,
    }) {
        Ok(c) => c,
        Err(e) => {
            return ToolRun::stop(
                StageStatus::Unavailable,
                format!("isolamento indisponível ({e}); não executada"),
            );
        }
    };
    drop(std::mem::replace(
        &mut child.stdin,
        Box::new(std::io::sink()),
    ));
    let cap = spec.max_output_bytes;
    let stdout = std::mem::replace(&mut child.stdout, Box::new(std::io::empty()));
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take(cap + 1).read_to_end(&mut buf);
        buf
    });
    let stderr = std::mem::replace(&mut child.stderr, Box::new(std::io::empty()));
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.take(MAX_STDERR_BYTES).read_to_end(&mut buf);
    });
    let deadline = clock + Duration::from_millis(spec.timeout_ms);
    let exit = loop {
        match child.try_wait() {
            Ok(Some(code)) => break Some(code),
            Ok(None) if Instant::now() >= deadline => break None,
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(_) => break None,
        }
    };
    // Encerrar o job derruba a árvore inteira e fecha os pipes que os leitores esperam.
    child.kill();
    drop(child);
    let stdout = reader.join().unwrap_or_default();
    let _ = err_reader.join();
    let duration_ms = clock.elapsed().as_millis() as u64;
    let (status, detail) = match exit {
        None => (
            StageStatus::BudgetExceeded,
            Some(format!(
                "prazo de {} ms excedido; encerrada",
                spec.timeout_ms
            )),
        ),
        Some(_) if stdout.len() as u64 > cap => (
            StageStatus::Failed,
            Some(format!("saída acima de {cap} bytes; descartada")),
        ),
        Some(code) if code != 0 => (
            StageStatus::Failed,
            Some(format!("terminou com código {code:#x}")),
        ),
        Some(_) => (StageStatus::Completed, None),
    };
    ToolRun {
        stdout: if status == StageStatus::Completed {
            stdout
        } else {
            Vec::new()
        },
        status,
        detail,
        duration_ms,
    }
}

/// Estágio e evidências de uma ferramenta para um objeto, pelo leitor do `adapter`. Evidência sem
/// indicador: em shadow, nenhuma ferramenta muda a avaliação (ADR-016) até medir falsos positivos.
pub fn tool_findings(
    spec: &ToolSpec,
    root: &Path,
    subject_id: &str,
    bytes: &[u8],
) -> (StageRecord, Vec<Evidence>) {
    let run = run(spec, root, bytes);
    let stage = |status, detail| StageRecord {
        tool_version: Some(spec.version.clone()),
        duration_ms: Some(run.duration_ms),
        stage: spec.tool_id.clone(),
        status,
        detail,
    };
    if run.status != StageStatus::Completed {
        return (stage(run.status, run.detail), Vec::new());
    }
    let described: Result<Vec<String>, String> = match spec.adapter() {
        "die" => die::parse(&run.stdout).map(|v| v.iter().map(|d| d.describe()).collect()),
        "capa" => crate::parsers::capa::parse(&run.stdout)
            .map(|v| v.iter().map(|c| c.describe()).collect()),
        "floss" => crate::parsers::floss::parse(&run.stdout).map(|c| vec![c.describe()]),
        other => Err(format!("adaptador {other} desconhecido")),
    };
    match described {
        Err(e) => (stage(StageStatus::Failed, Some(e)), Vec::new()),
        Ok(lines) => {
            let evidence = lines
                .iter()
                .enumerate()
                .map(|(i, d)| Evidence {
                    evidence_id: format!("e-{subject_id}-{}-{i}", spec.tool_id),
                    subject_id: subject_id.to_string(),
                    origin: spec.tool_id.clone(),
                    origin_version: spec.version.clone(),
                    category: EvidenceCategory::Observation,
                    description: format!("{} (shadow): {d}", spec.name),
                    indicator: None,
                })
                .collect::<Vec<_>>();
            let detail = format!("{} achados em {} ms", evidence.len(), run.duration_ms);
            (stage(StageStatus::Completed, Some(detail)), evidence)
        }
    }
}
