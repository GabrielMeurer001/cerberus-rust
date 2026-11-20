//! Porta do histórico de análises (F3, ADR-001). O caso de uso em `crate::history` decide;
//! o adaptador só guarda e devolve registros prontos.

use serde::Serialize;

use super::contract::{Assessment, ReadStatus, ScanReport};

/// Um objeto com o hash procurado, numa análise do histórico: só fatos já gravados.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sighting {
    pub scan_id: String,
    pub started_unix_ms: u64,
    pub subject_id: String,
    pub locator: String,
    /// Avaliação gravada para o objeto, se a análise produziu achado para ele.
    pub assessment: Option<Assessment>,
    pub policy_version: Option<String>,
}

/// Relatório validado e serializado pelo caso de uso, pronto para persistir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRecord {
    pub report: ScanReport,
    /// SHA-256 de `canonical_json`; identifica o conteúdo para a idempotência.
    pub report_sha256: String,
    /// `serde_json` do relatório, a fonte da verdade no adaptador.
    pub canonical_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// Já existe registro com esse `scan_id` (unicidade de identidade técnica).
    Duplicate(String),
    /// Falha do armazenamento, sem interpretação de domínio.
    Backend(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Duplicate(id) => write!(f, "scan_id {id} já existe no armazenamento"),
            Self::Backend(e) => write!(f, "armazenamento: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Fatos estruturais de uma análise gravada para listagem, sem ler `report_json`.
/// Agregações e contagens de apresentação ficam na aplicação (ADR-001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanFacts {
    pub scan_id: String,
    pub started_unix_ms: u64,
    pub duration_ms: u64,
    /// Caminhos dos objetos de topo (`parent_id` ausente), na ordem gravada.
    pub top_locators: Vec<String>,
    /// Status de leitura gravados por objeto.
    pub read_statuses: Vec<ReadStatus>,
    /// Avaliações gravadas por achado.
    pub assessments: Vec<Assessment>,
}

/// Operações estruturais do histórico. Ordem das listas: `started_unix_ms` decrescente, depois
/// `scan_id` crescente (e `subject_id` crescente nas ocorrências), igual em todo adaptador
/// (paridade, DB-01).
pub trait HistoryStore {
    fn get(&self, scan_id: &str) -> Result<Option<ScanRecord>, StoreError>;
    /// Grava o registro inteiro ou nada; `Duplicate` se o `scan_id` já existe.
    fn insert(&mut self, record: &ScanRecord) -> Result<(), StoreError>;
    /// Objetos cujo `sha256` é exatamente o informado, com o achado gravado para cada um.
    fn sightings(&self, sha256: &str) -> Result<Vec<Sighting>, StoreError>;
    fn page(&self, offset: usize, limit: usize) -> Result<Vec<ScanRecord>, StoreError>;
    /// Página de fatos estruturais sem desserializar `report_json`.
    fn page_facts(&self, offset: usize, limit: usize) -> Result<Vec<ScanFacts>, StoreError>;
    /// Apaga todas as análises de uma vez (tudo ou nada). Devolve quantas havia.
    fn clear(&mut self) -> Result<usize, StoreError>;
}
