//! Contrato do relatório da primeira fatia (docs/03-Arquitetura/Contratos.md).

use serde::{Deserialize, Serialize};

/// Versão do esquema do relatório. Mudança de major exige suporte explícito ou erro recuperável.
pub const SCHEMA_VERSION: &str = "0.1.0";

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReadStatus {
    Complete,
    Partial,
    Encrypted,
    Unsupported,
    BudgetExceeded,
    ParserError,
    IoError,
    Cancelled,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Pe,
    Zip,
    Unknown,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Assessment {
    ThreatIdentified,
    Suspicious,
    NoEvidenceDetected,
    Inconclusive,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceCategory {
    Observation,
    Inference,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub subject_id: String,
    pub parent_id: Option<String>,
    /// Caminho como informado pelo usuário, apenas para apresentação.
    pub locator: String,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub format: Format,
    pub read_status: ReadStatus,
    pub bytes_read: u64,
    /// Lacunas observáveis: o que não foi examinado e por quê.
    pub gaps: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub evidence_id: String,
    pub subject_id: String,
    pub origin: String,
    pub origin_version: String,
    pub category: EvidenceCategory,
    pub description: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub finding_id: String,
    pub subject_id: String,
    pub policy_version: String,
    pub assessment: Assessment,
    pub engines_applied: Vec<String>,
    pub evidence_refs: Vec<String>,
    pub reason: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    pub schema_version: String,
    pub scan_id: String,
    pub tool_version: String,
    pub policy_version: String,
    pub started_unix_ms: u64,
    pub duration_ms: u64,
    pub subjects: Vec<Subject>,
    pub evidence: Vec<Evidence>,
    pub findings: Vec<Finding>,
}

#[derive(Debug)]
pub enum ContractError {
    Json(serde_json::Error),
    IncompatibleVersion { found: String, supported: String },
}

impl std::fmt::Display for ContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(e) => write!(f, "relatório inválido: {e}"),
            Self::IncompatibleVersion { found, supported } => {
                write!(f, "schema_version {found} incompatível com {supported}")
            }
        }
    }
}

impl std::error::Error for ContractError {}

fn major(version: &str) -> &str {
    version.split('.').next().unwrap_or(version)
}

impl ScanReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("ScanReport sempre serializa")
    }

    /// Lê um relatório e recusa major diferente antes de interpretar o resto.
    pub fn from_json(source: &str) -> Result<Self, ContractError> {
        #[derive(Deserialize)]
        struct Header {
            schema_version: String,
        }
        let header: Header = serde_json::from_str(source).map_err(ContractError::Json)?;
        if major(&header.schema_version) != major(SCHEMA_VERSION) {
            return Err(ContractError::IncompatibleVersion {
                found: header.schema_version,
                supported: SCHEMA_VERSION.to_string(),
            });
        }
        serde_json::from_str(source).map_err(ContractError::Json)
    }
}
