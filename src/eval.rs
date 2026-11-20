//! Ledger de avaliação de engenharia (ADR-008): corpus fixo → rodada gravada em JSON →
//! comparação entre rodadas. O JSON é o registro; `eval import` copia rodadas para um banco de
//! engenharia separado do histórico do produto (F3.6).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::TOOL_VERSION;
use crate::domain::budget::Budget;
use crate::domain::contract::{Assessment, Format, ReadStatus, SCHEMA_VERSION};
use crate::domain::history::StoreError;
use crate::domain::policy::POLICY_VERSION;
use crate::history::Recorded;
use crate::scan::{Engines, Isolation, scan_paths_with};
use crate::store::ledger::LedgerDb;

pub const LEDGER_VERSION: &str = "0.2.0";
/// PERF-01: piora relativa de p95 que conta como regressão.
pub const LATENCY_REGRESSION: f64 = 0.15;
/// Abaixo disso a variação de p95 é ruído de medição em corpus pequeno.
pub const LATENCY_FLOOR_US: u64 = 5_000;
/// Com menos casos, p95 é quase o caso mais lento e oscila ~50% entre rodadas iguais (EXP-01).
pub const MIN_CASES_FOR_LATENCY: usize = 20;
/// Abaixo disso a variação de pico de memória é ruído do runtime.
pub const MEMORY_FLOOR_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    Benign,
    Malicious,
    Synthetic,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct Expectation {
    pub read_status: Option<ReadStatus>,
    pub format: Option<Format>,
    pub assessment: Option<Assessment>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct CorpusCase {
    /// `C-<ÁREA>-<NN>`, mesmo vocabulário do catálogo de testes.
    pub id: String,
    /// Relativo à pasta do manifesto.
    pub path: String,
    pub label: Label,
    pub origin: String,
    pub sha256: Option<String>,
    #[serde(default)]
    pub expect: Expectation,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub cases: Vec<CorpusCase>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    pub read_status: ReadStatus,
    pub format: Format,
    pub assessment: Assessment,
    pub objects: usize,
    pub objects_complete: usize,
    pub gaps: usize,
    /// Pico de memória do worker (desde 0.2.0); ausente em execução no processo.
    #[serde(default)]
    pub peak_memory_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct CaseResult {
    pub id: String,
    pub label: Label,
    pub sha256_ok: Option<bool>,
    pub expected: Expectation,
    pub actual: Observed,
    pub matches: bool,
    pub duration_us: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct Summary {
    pub cases: usize,
    pub matches: usize,
    pub match_rate: f64,
    pub inconclusive: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub objects: usize,
    pub objects_complete: usize,
    pub coverage_rate: f64,
    pub gaps: usize,
    pub p50_us: u64,
    pub p95_us: u64,
    /// Maior pico de memória do worker entre os casos (desde 0.2.0).
    #[serde(default)]
    pub peak_memory_bytes: u64,
    pub total_us: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct RunRecord {
    pub ledger_version: String,
    pub run_id: String,
    pub started_unix_ms: u64,
    pub tool_version: String,
    pub schema_version: String,
    pub policy_version: String,
    pub git_commit: String,
    pub git_dirty: Option<bool>,
    pub host: BTreeMap<String, String>,
    pub budget: BTreeMap<String, u64>,
    pub manifest_sha256: String,
    pub cases: Vec<CaseResult>,
    pub summary: Summary,
}

fn git(args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("git").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = ((p * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

fn rate(part: usize, whole: usize) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64
    }
}

fn flags(a: Assessment) -> bool {
    matches!(a, Assessment::ThreatIdentified | Assessment::Suspicious)
}

pub fn summarize(cases: &[CaseResult]) -> Summary {
    let mut durations: Vec<u64> = cases.iter().map(|c| c.duration_us).collect();
    durations.sort_unstable();
    let objects = cases.iter().map(|c| c.actual.objects).sum();
    let objects_complete = cases.iter().map(|c| c.actual.objects_complete).sum();
    let matches = cases.iter().filter(|c| c.matches).count();
    Summary {
        cases: cases.len(),
        matches,
        match_rate: rate(matches, cases.len()),
        inconclusive: cases
            .iter()
            .filter(|c| c.actual.assessment == Assessment::Inconclusive)
            .count(),
        false_positives: cases
            .iter()
            .filter(|c| c.label == Label::Benign && flags(c.actual.assessment))
            .count(),
        false_negatives: cases
            .iter()
            .filter(|c| c.label == Label::Malicious && !flags(c.actual.assessment))
            .count(),
        objects,
        objects_complete,
        coverage_rate: rate(objects_complete, objects),
        gaps: cases.iter().map(|c| c.actual.gaps).sum(),
        p50_us: percentile(&durations, 0.50),
        p95_us: percentile(&durations, 0.95),
        peak_memory_bytes: cases
            .iter()
            .filter_map(|c| c.actual.peak_memory_bytes)
            .max()
            .unwrap_or(0),
        total_us: durations.iter().sum(),
    }
}

/// Roda o corpus do manifesto e devolve a rodada. Não grava nada, salvo com `history`: aí cada
/// caso também é gravado no histórico dentro do tempo medido (PERF-01 de ponta a ponta, como
/// `scan --history`).
pub fn run(
    manifest_path: &Path,
    budget: Budget,
    isolation: &Isolation,
    engines: &Engines,
    mut history: Option<&mut crate::store::sqlite::SqliteHistory>,
) -> Result<RunRecord, String> {
    let source = std::fs::read(manifest_path)
        .map_err(|e| format!("manifesto {}: {e}", manifest_path.display()))?;
    let manifest: Manifest =
        serde_json::from_slice(&source).map_err(|e| format!("manifesto inválido: {e}"))?;
    let base = manifest_path.parent().unwrap_or(Path::new("."));
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let mut cases = Vec::with_capacity(manifest.cases.len());
    for (index, case) in manifest.cases.iter().enumerate() {
        let path: PathBuf = base.join(&case.path);
        let clock = Instant::now();
        let mut report = scan_paths_with(&[path.as_path()], budget, isolation, engines);
        if let Some(store) = history.as_deref_mut() {
            // Um id por caso: casos no mesmo milissegundo não colidem no histórico.
            report.scan_id = format!("eval-{started}-{index}");
            crate::history::record_scan(store, &report)
                .map_err(|e| format!("histórico, caso {}: {e}", case.id))?;
        }
        let duration_us = clock.elapsed().as_micros() as u64;
        let root = &report.subjects[0];
        let actual = Observed {
            read_status: root.read_status,
            format: root.format,
            assessment: report.findings[0].assessment,
            objects: report.subjects.len(),
            objects_complete: report
                .subjects
                .iter()
                .filter(|s| s.read_status == ReadStatus::Complete)
                .count(),
            gaps: report.subjects.iter().map(|s| s.gaps.len()).sum(),
            peak_memory_bytes: root.worker.as_ref().and_then(|w| w.peak_memory_bytes),
        };
        let sha256_ok = case.sha256.as_ref().map(|expected| {
            root.sha256
                .as_ref()
                .is_some_and(|got| got.eq_ignore_ascii_case(expected))
        });
        let e = &case.expect;
        let matches = sha256_ok != Some(false)
            && e.read_status.is_none_or(|v| v == actual.read_status)
            && e.format.is_none_or(|v| v == actual.format)
            && e.assessment.is_none_or(|v| v == actual.assessment);
        cases.push(CaseResult {
            id: case.id.clone(),
            label: case.label,
            sha256_ok,
            expected: e.clone(),
            actual,
            matches,
            duration_us,
        });
    }

    let git_commit = git(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| "unknown".into());
    let git_dirty = git(&["status", "--porcelain"]).map(|s| !s.is_empty());
    let host = BTreeMap::from([
        ("os".to_string(), std::env::consts::OS.to_string()),
        ("arch".to_string(), std::env::consts::ARCH.to_string()),
        (
            "cpus".to_string(),
            std::thread::available_parallelism()
                .map(|n| n.to_string())
                .unwrap_or_default(),
        ),
    ]);
    let budget_map = BTreeMap::from([
        ("max_file_bytes".to_string(), budget.max_file_bytes),
        ("max_parse_bytes".to_string(), budget.max_parse_bytes),
        ("max_imports".to_string(), budget.max_imports as u64),
        ("max_depth".to_string(), u64::from(budget.max_depth)),
        ("max_expanded_bytes".to_string(), budget.max_expanded_bytes),
        ("max_entries".to_string(), budget.max_entries as u64),
        ("max_item_ms".to_string(), budget.max_item_ms),
        ("max_worker_memory".to_string(), budget.max_worker_memory),
    ]);
    let summary = summarize(&cases);
    Ok(RunRecord {
        ledger_version: LEDGER_VERSION.to_string(),
        run_id: format!("run-{started}-{git_commit}"),
        started_unix_ms: started,
        tool_version: TOOL_VERSION.to_string(),
        schema_version: SCHEMA_VERSION.to_string(),
        policy_version: POLICY_VERSION.to_string(),
        git_commit,
        git_dirty,
        host,
        budget: budget_map,
        manifest_sha256: format!("{:x}", Sha256::digest(&source)),
        cases,
        summary,
    })
}

/// Grava a rodada em `dir/<run_id>.json` sem sobrescrever rodadas anteriores e devolve o caminho.
pub fn save(record: &RunRecord, dir: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let json = serde_json::to_string_pretty(record).expect("RunRecord sempre serializa");
    for attempt in 0..1000 {
        let name = match attempt {
            0 => format!("{}.json", record.run_id),
            n => format!("{}-{n}.json", record.run_id),
        };
        let path = dir.join(name);
        // create_new: duas rodadas no mesmo milissegundo nunca apagam histórico.
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                std::io::Write::write_all(&mut file, json.as_bytes())
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Err(format!("{}: nomes de rodada esgotados", dir.display()))
}

/// Maior número de arquivos que `corpus_init` registra por execução.
pub const MAX_CORPUS_FILES: usize = 100_000;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CorpusInit {
    pub added: usize,
    /// Arquivos com SHA-256 já presente no manifesto (cópias não contam como casos independentes).
    pub duplicates: usize,
    /// Links simbólicos, junções e entradas ilegíveis, não seguidos.
    pub skipped: usize,
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

/// Registra no manifesto local os arquivos de `root`, sem copiar nada: guarda caminho, rótulo,
/// origem e SHA-256. Reexecutar acrescenta só o que é novo; IDs existentes não mudam.
/// `max_depth` limita as subpastas percorridas (`Some(0)`: só a própria pasta).
pub fn corpus_init(
    root: &Path,
    manifest_path: &Path,
    label: Label,
    origin: &str,
    max_depth: Option<usize>,
) -> Result<CorpusInit, String> {
    let mut manifest = match std::fs::read(manifest_path) {
        Ok(bytes) => serde_json::from_slice::<Manifest>(&bytes)
            .map_err(|e| format!("manifesto {}: inválido: {e}", manifest_path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Manifest { cases: Vec::new() },
        Err(e) => return Err(format!("manifesto {}: {e}", manifest_path.display())),
    };
    let mut known: std::collections::HashSet<String> = manifest
        .cases
        .iter()
        .filter_map(|c| c.sha256.clone())
        .collect();
    let mut next = manifest
        .cases
        .iter()
        .filter_map(|c| c.id.strip_prefix("C-LOC-")?.parse::<usize>().ok())
        .max()
        .unwrap_or(0)
        + 1;
    let root = std::fs::canonicalize(root).map_err(|e| format!("{}: {e}", root.display()))?;
    // shortcut: tira o prefixo `\\?\` que canonicalize põe em caminhos locais do Windows, para o
    // manifesto ficar legível; caminhos UNC (`\\?\UNC\`) ficam como estão.
    let root = match root.to_str().and_then(|p| p.strip_prefix(r"\\?\")) {
        Some(plain) if !plain.starts_with("UNC") => PathBuf::from(plain),
        _ => root,
    };

    let mut report = CorpusInit::default();
    let mut pending = vec![(root, 0usize)];
    let mut files = Vec::new();
    while let Some((dir, depth)) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            report.skipped += 1;
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                report.skipped += 1;
                continue;
            };
            // symlink_metadata não segue links: link ou junção pode apontar para fora da pasta.
            match entry.path().symlink_metadata() {
                Ok(m) if m.file_type().is_symlink() => report.skipped += 1,
                Ok(m) if m.is_dir() => {
                    if max_depth.is_none_or(|max| depth < max) {
                        pending.push((entry.path(), depth + 1));
                    }
                }
                Ok(m) if m.is_file() => files.push(entry.path()),
                _ => report.skipped += 1,
            }
        }
    }
    files.sort();
    for path in files {
        if report.added >= MAX_CORPUS_FILES {
            return Err(format!(
                "mais de {MAX_CORPUS_FILES} arquivos novos; divida a pasta em partes"
            ));
        }
        let Ok(sha) = sha256_file(&path) else {
            report.skipped += 1;
            continue;
        };
        if !known.insert(sha.clone()) {
            report.duplicates += 1;
            continue;
        }
        manifest.cases.push(CorpusCase {
            id: format!("C-LOC-{next:04}"),
            path: path.to_string_lossy().into_owned(),
            label,
            origin: origin.to_string(),
            sha256: Some(sha),
            expect: Expectation::default(),
        });
        next += 1;
        report.added += 1;
    }

    if let Some(dir) = manifest_path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let json = serde_json::to_string_pretty(&manifest).expect("Manifest sempre serializa");
    std::fs::write(
        manifest_path,
        json + "
",
    )
    .map_err(|e| format!("manifesto {}: {e}", manifest_path.display()))?;
    Ok(report)
}

pub fn load(path: &Path) -> Result<RunRecord, String> {
    let source = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_slice(&source).map_err(|e| format!("{}: rodada inválida: {e}", path.display()))
}

fn major(version: &str) -> &str {
    version.split('.').next().unwrap_or(version)
}

/// Grava a rodada no banco de engenharia (F3.6). Validação e idempotência decididas aqui:
/// mesmo conteúdo não muda nada; mesmo `run_id` com outro conteúdo é conflito.
pub fn import_run(db: &mut LedgerDb, record: &RunRecord) -> Result<Recorded, String> {
    if major(&record.ledger_version) != major(LEDGER_VERSION) {
        return Err(format!(
            "{}: ledger_version {} incompatível com {LEDGER_VERSION}",
            record.run_id, record.ledger_version
        ));
    }
    let mut ids = std::collections::HashSet::new();
    if let Some(c) = record.cases.iter().find(|c| !ids.insert(c.id.as_str())) {
        return Err(format!("{}: caso repetido {}", record.run_id, c.id));
    }
    let json = serde_json::to_string(record).expect("RunRecord sempre serializa");
    let sha = format!("{:x}", Sha256::digest(json.as_bytes()));
    let decide = |stored: Option<(String, String)>| match stored {
        Some((s, _)) if s == sha => Ok(Recorded::AlreadyPresent),
        Some(_) => Err(format!(
            "{}: já importada com outro conteúdo",
            record.run_id
        )),
        None => Err(format!("{}: duplicado sem registro legível", record.run_id)),
    };
    if let Some(stored) = db.get(&record.run_id).map_err(|e| e.to_string())? {
        return decide(Some(stored));
    }
    match db.insert(record, &sha, &json) {
        Ok(()) => Ok(Recorded::New),
        // Outro escritor gravou entre a leitura e a escrita: relê e decide de novo (ADR-001).
        Err(StoreError::Duplicate(_)) => decide(db.get(&record.run_id).map_err(|e| e.to_string())?),
        Err(e) => Err(e.to_string()),
    }
}

/// Relê todas as rodadas do banco, conferindo o hash de cada uma.
pub fn stored_runs(db: &LedgerDb) -> Result<Vec<RunRecord>, String> {
    db.runs()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|(sha, json)| {
            if format!("{:x}", Sha256::digest(json.as_bytes())) != sha {
                return Err("rodada corrompida: hash não confere".to_string());
            }
            serde_json::from_str(&json).map_err(|e| format!("rodada ilegível: {e}"))
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeKind {
    /// Caso deixou de bater com o esperado.
    Regression,
    /// Caso passou a bater com o esperado.
    Improvement,
    /// Resultado observado mudou sem alterar o acerto (ex.: cobertura ou lacunas).
    Changed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseChange {
    pub id: String,
    pub kind: ChangeKind,
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct Comparison {
    /// Métrica, valor antes, valor depois.
    pub metrics: Vec<(&'static str, f64, f64)>,
    pub changes: Vec<CaseChange>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub regression_reasons: Vec<String>,
    /// Avisos que não são regressão (ex.: métrica não avaliada).
    pub notes: Vec<String>,
}

impl Comparison {
    pub fn has_regression(&self) -> bool {
        !self.regression_reasons.is_empty()
    }
}

pub fn compare(before: &RunRecord, after: &RunRecord) -> Comparison {
    let (a, b) = (&before.summary, &after.summary);
    let mut cmp = Comparison {
        metrics: vec![
            ("match_rate", a.match_rate, b.match_rate),
            ("coverage_rate", a.coverage_rate, b.coverage_rate),
            ("inconclusive", a.inconclusive as f64, b.inconclusive as f64),
            (
                "false_positives",
                a.false_positives as f64,
                b.false_positives as f64,
            ),
            (
                "false_negatives",
                a.false_negatives as f64,
                b.false_negatives as f64,
            ),
            ("objects", a.objects as f64, b.objects as f64),
            ("gaps", a.gaps as f64, b.gaps as f64),
            (
                "peak_memory_mb",
                a.peak_memory_bytes as f64 / 1_048_576.0,
                b.peak_memory_bytes as f64 / 1_048_576.0,
            ),
            ("p50_us", a.p50_us as f64, b.p50_us as f64),
            ("p95_us", a.p95_us as f64, b.p95_us as f64),
            ("total_us", a.total_us as f64, b.total_us as f64),
        ],
        ..Comparison::default()
    };

    let old: BTreeMap<&str, &CaseResult> =
        before.cases.iter().map(|c| (c.id.as_str(), c)).collect();
    let new: BTreeMap<&str, &CaseResult> = after.cases.iter().map(|c| (c.id.as_str(), c)).collect();
    cmp.removed = old
        .keys()
        .filter(|id| !new.contains_key(*id))
        .map(|id| id.to_string())
        .collect();
    cmp.added = new
        .keys()
        .filter(|id| !old.contains_key(*id))
        .map(|id| id.to_string())
        .collect();
    for (id, b_case) in &new {
        let Some(a_case) = old.get(id) else { continue };
        let kind = match (a_case.matches, b_case.matches) {
            (true, false) => ChangeKind::Regression,
            (false, true) => ChangeKind::Improvement,
            // Pico de memória varia alguns KB entre rodadas iguais; mudança de resultado é o resto.
            _ if Observed {
                peak_memory_bytes: None,
                ..a_case.actual.clone()
            } != Observed {
                peak_memory_bytes: None,
                ..b_case.actual.clone()
            } =>
            {
                ChangeKind::Changed
            }
            _ => continue,
        };
        cmp.changes.push(CaseChange {
            id: id.to_string(),
            kind,
            detail: format!("{:?} → {:?}", a_case.actual, b_case.actual),
        });
    }
    let order = |k: &ChangeKind| match k {
        ChangeKind::Regression => 0,
        ChangeKind::Improvement => 1,
        ChangeKind::Changed => 2,
    };
    cmp.changes.sort_by_key(|c| order(&c.kind));

    let lost = cmp
        .changes
        .iter()
        .filter(|c| c.kind == ChangeKind::Regression)
        .count();
    if lost > 0 {
        cmp.regression_reasons
            .push(format!("{lost} caso(s) deixaram de bater com o esperado"));
    }
    if b.false_positives > a.false_positives {
        cmp.regression_reasons.push(format!(
            "falsos positivos {} → {}",
            a.false_positives, b.false_positives
        ));
    }
    if a.cases.min(b.cases) < MIN_CASES_FOR_LATENCY {
        cmp.notes.push(format!(
            "latência não avaliada como regressão: menos de {MIN_CASES_FOR_LATENCY} casos"
        ));
    } else if b.p95_us > a.p95_us.saturating_add(LATENCY_FLOOR_US)
        && b.p95_us as f64 > a.p95_us as f64 * (1.0 + LATENCY_REGRESSION)
    {
        cmp.regression_reasons
            .push(format!("p95 {} µs → {} µs (> 15%)", a.p95_us, b.p95_us));
    }
    if b.peak_memory_bytes > a.peak_memory_bytes.saturating_add(MEMORY_FLOOR_BYTES)
        && b.peak_memory_bytes as f64 > a.peak_memory_bytes as f64 * (1.0 + LATENCY_REGRESSION)
    {
        cmp.regression_reasons.push(format!(
            "pico de memória {} → {} bytes (> 15%)",
            a.peak_memory_bytes, b.peak_memory_bytes
        ));
    }
    cmp
}

fn delta(before: f64, after: f64) -> String {
    if before == 0.0 {
        return if after == 0.0 {
            "=".into()
        } else {
            "novo".into()
        };
    }
    format!("{:+.1}%", (after - before) / before * 100.0)
}

/// Texto para o terminal: métricas, casos que mudaram (regressões primeiro) e veredito.
pub fn render(before: &RunRecord, after: &RunRecord, cmp: &Comparison) -> String {
    let mut s = format!("{} → {}\n\n", before.run_id, after.run_id);
    s.push_str(&format!(
        "{:<16} {:>14} {:>14} {:>10}\n",
        "métrica", "antes", "depois", "Δ"
    ));
    for (name, a, b) in &cmp.metrics {
        s.push_str(&format!(
            "{name:<16} {a:>14.4} {b:>14.4} {:>10}\n",
            delta(*a, *b)
        ));
    }
    if !cmp.changes.is_empty() {
        s.push_str("\ncasos que mudaram:\n");
        for c in &cmp.changes {
            s.push_str(&format!("  {:?} {}: {}\n", c.kind, c.id, c.detail));
        }
    }
    for (title, ids) in [("adicionados", &cmp.added), ("removidos", &cmp.removed)] {
        if !ids.is_empty() {
            s.push_str(&format!("\n{title}: {}\n", ids.join(", ")));
        }
    }
    for note in &cmp.notes {
        s.push_str(&format!(
            "
nota: {note}
"
        ));
    }
    if before.manifest_sha256 != after.manifest_sha256 {
        s.push_str("\naviso: manifestos diferentes; compare com cautela\n");
    }
    s.push_str(&match cmp.has_regression() {
        true => format!("\nREGRESSÃO: {}\n", cmp.regression_reasons.join("; ")),
        false => "\nsem regressão\n".to_string(),
    });
    s
}
