//! Casos de uso do histórico de análises (F3). Validação, idempotência e projeções ficam aqui,
//! nunca no adaptador de persistência (ADR-001).

use std::collections::HashSet;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::domain::contract::{Assessment, SCHEMA_VERSION, ScanReport};
use crate::domain::history::{HistoryStore, ScanFacts, ScanRecord, StoreError};

/// Maior página aceita por `list`; protege a memória do chamador.
pub const MAX_PAGE: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryError {
    /// Relatório ou argumento que o domínio recusa; nada é gravado.
    Invalid(String),
    /// Mesmo `scan_id` já gravado com conteúdo diferente; nada é gravado.
    Conflict(String),
    Store(StoreError),
}

impl std::fmt::Display for HistoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(e) => write!(f, "relatório recusado: {e}"),
            Self::Conflict(id) => write!(f, "scan_id {id} já registrado com outro conteúdo"),
            Self::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for HistoryError {}

impl From<StoreError> for HistoryError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    New,
    /// O mesmo conteúdo já estava gravado; nada mudou.
    AlreadyPresent,
}

pub use crate::domain::history::Sighting;

/// Linha da listagem: a análise e a avaliação gravada de cada arquivo selecionado (objetos de topo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanSummary {
    pub scan_id: String,
    pub started_unix_ms: u64,
    pub policy_version: String,
    pub files: Vec<FileSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileSummary {
    pub locator: String,
    pub sha256: Option<String>,
    pub assessment: Option<Assessment>,
}

pub fn summarize(report: &ScanReport) -> ScanSummary {
    ScanSummary {
        scan_id: report.scan_id.clone(),
        started_unix_ms: report.started_unix_ms,
        policy_version: report.policy_version.clone(),
        files: report
            .subjects
            .iter()
            .filter(|s| s.parent_id.is_none())
            .map(|s| FileSummary {
                locator: s.locator.clone(),
                sha256: s.sha256.clone(),
                assessment: report
                    .findings
                    .iter()
                    .find(|f| f.subject_id == s.subject_id)
                    .map(|f| f.assessment),
            })
            .collect(),
    }
}

fn major(version: &str) -> &str {
    version.split('.').next().unwrap_or(version)
}

fn validate(report: &ScanReport) -> Result<(), String> {
    if major(&report.schema_version) != major(SCHEMA_VERSION) {
        return Err(format!(
            "schema_version {} incompatível com {SCHEMA_VERSION}",
            report.schema_version
        ));
    }
    if report.scan_id.trim().is_empty() {
        return Err("scan_id vazio".into());
    }
    let mut subjects = HashSet::new();
    for s in &report.subjects {
        if !subjects.insert(s.subject_id.as_str()) {
            return Err(format!("subject_id repetido: {}", s.subject_id));
        }
    }
    for s in &report.subjects {
        if let Some(parent) = &s.parent_id
            && !subjects.contains(parent.as_str())
        {
            return Err(format!("{}: parent_id {parent} inexistente", s.subject_id));
        }
    }
    let mut evidence = HashSet::new();
    for e in &report.evidence {
        if !evidence.insert(e.evidence_id.as_str()) {
            return Err(format!("evidence_id repetido: {}", e.evidence_id));
        }
        if !subjects.contains(e.subject_id.as_str()) {
            return Err(format!(
                "{}: subject_id {} inexistente",
                e.evidence_id, e.subject_id
            ));
        }
    }
    let mut findings = HashSet::new();
    // A política emite uma avaliação por objeto; duas tornariam a consulta por hash ambígua.
    let mut assessed = HashSet::new();
    for f in &report.findings {
        if !findings.insert(f.finding_id.as_str()) {
            return Err(format!("finding_id repetido: {}", f.finding_id));
        }
        if !assessed.insert(f.subject_id.as_str()) {
            return Err(format!(
                "{}: segundo achado para {}",
                f.finding_id, f.subject_id
            ));
        }
        if !subjects.contains(f.subject_id.as_str()) {
            return Err(format!(
                "{}: subject_id {} inexistente",
                f.finding_id, f.subject_id
            ));
        }
        if let Some(r) = f
            .evidence_refs
            .iter()
            .find(|r| !evidence.contains(r.as_str()))
        {
            return Err(format!("{}: evidência {r} inexistente", f.finding_id));
        }
    }
    Ok(())
}

/// Valida e projeta o relatório no registro persistível.
pub fn to_record(report: &ScanReport) -> Result<ScanRecord, HistoryError> {
    validate(report).map_err(HistoryError::Invalid)?;
    // Serializa o tipo, não o texto de entrada: a ordem dos campos é fixa e o hash é estável.
    let canonical_json = serde_json::to_string(report).expect("ScanReport sempre serializa");
    Ok(ScanRecord {
        report: report.clone(),
        report_sha256: format!("{:x}", Sha256::digest(canonical_json.as_bytes())),
        canonical_json,
    })
}

/// Grava o relatório. Idempotente para o mesmo conteúdo; conflito para conteúdo diferente.
pub fn record_scan(
    store: &mut impl HistoryStore,
    report: &ScanReport,
) -> Result<Recorded, HistoryError> {
    let record = to_record(report)?;
    let decide = |existing: ScanRecord| {
        if existing.report_sha256 == record.report_sha256 {
            Ok(Recorded::AlreadyPresent)
        } else {
            Err(HistoryError::Conflict(record.report.scan_id.clone()))
        }
    };
    if let Some(existing) = store.get(&record.report.scan_id)? {
        return decide(existing);
    }
    match store.insert(&record) {
        Ok(()) => Ok(Recorded::New),
        // Outro escritor gravou entre a leitura e a escrita: relê e decide de novo (ADR-001).
        Err(StoreError::Duplicate(_)) => match store.get(&record.report.scan_id)? {
            Some(existing) => decide(existing),
            None => Err(HistoryError::Store(StoreError::Backend(
                "duplicado relatado sem registro legível".into(),
            ))),
        },
        Err(e) => Err(e.into()),
    }
}

pub fn show(store: &impl HistoryStore, scan_id: &str) -> Result<Option<ScanReport>, HistoryError> {
    Ok(store.get(scan_id)?.map(|r| r.report))
}

/// Apaga o histórico inteiro. Irreversível: quem chama confirma com o usuário antes.
pub fn clear(store: &mut impl HistoryStore) -> Result<usize, HistoryError> {
    Ok(store.clear()?)
}

pub fn list(
    store: &impl HistoryStore,
    offset: usize,
    limit: usize,
) -> Result<Vec<ScanReport>, HistoryError> {
    if limit == 0 || limit > MAX_PAGE {
        return Err(HistoryError::Invalid(format!(
            "limite {limit} fora de 1..={MAX_PAGE}"
        )));
    }
    Ok(store
        .page(offset, limit)?
        .into_iter()
        .map(|r| r.report)
        .collect())
}

/// Lista fatos estruturais das análises sem carregar `report_json` inteiros.
pub fn list_facts(
    store: &impl HistoryStore,
    offset: usize,
    limit: usize,
) -> Result<Vec<ScanFacts>, HistoryError> {
    if limit == 0 || limit > MAX_PAGE {
        return Err(HistoryError::Invalid(format!(
            "limite {limit} fora de 1..={MAX_PAGE}"
        )));
    }
    Ok(store.page_facts(offset, limit)?)
}

/// Onde um conteúdo já apareceu, com a avaliação gravada em cada análise.
pub fn find_by_sha256(
    store: &impl HistoryStore,
    sha256: &str,
) -> Result<Vec<Sighting>, HistoryError> {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(HistoryError::Invalid(format!("sha256 inválido: {sha256}")));
    }
    Ok(store.sightings(&sha256.to_ascii_lowercase())?)
}
