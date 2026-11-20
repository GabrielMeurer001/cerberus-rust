//! Contrato do relatório da primeira fatia (docs/03-Arquitetura/Contratos.md).

use serde::{Deserialize, Serialize};

/// Versão do esquema do relatório. Mudança de major exige suporte explícito ou erro recuperável.
pub const SCHEMA_VERSION: &str = "0.12.0";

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
    /// Arquivo 7z (desde 0.7.0).
    SevenZip,
    /// Arquivo RAR 4 ou 5 (desde 0.7.0).
    Rar,
    /// Dado sem código executável, reconhecido pelo conteúdo: Unity, imagem, áudio, vídeo, fonte ou
    /// JSON válido (desde 0.12.0, ADR-023). Lido inteiro por hash e YARA, sem leitor estrutural.
    Data,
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

/// Sinal que a política interpreta (desde 0.4.0). Ausente em observações de contexto.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Indicator {
    /// Conteúdo idêntico a item conhecido como malicioso numa fonte curada.
    KnownMalicious,
    /// Conteúdo idêntico a item conhecido como benigno numa fonte curada; contexto, não veredito.
    KnownBenign,
    /// Regra casou sem declarar veredito: justifica investigação (desde 0.5.0).
    SuspiciousPattern,
    /// Regra casou e declara `cerberus = "malicious"` nos metadados (desde 0.5.0).
    MaliciousPattern,
    /// Regra de empacotamento ou cifragem (`cerberus = "packing"`): suspeito, salvo assinatura
    /// válida no mesmo objeto (desde 0.6.0).
    PackingPattern,
    /// Assinatura Authenticode válida verificada no núcleo; contexto, nunca veredito (desde 0.6.0).
    ValidSignature,
    /// Score do classificador estático abaixo do limiar operacional, ou de qualquer score até
    /// 0.9.0 (ADR-015). Registrado, nunca decide (desde 0.8.0).
    MlScore,
    /// Score do classificador no limiar operacional ou acima (desde 0.10.0). Decide até
    /// `Suspicious` só no recorte que a política validou (`policy::ml_decides`); fora dele, shadow.
    MlAboveThreshold,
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
    /// Estrutura PE lida (desde 0.2.0). Ausente quando o formato não é PE ou a leitura falhou.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe: Option<PeInfo>,
    /// Execução no worker isolado (desde 0.3.0). Presente só no objeto de topo analisado nele.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<WorkerStats>,
    /// Motores que examinaram o conteúdo deste objeto no worker (desde 0.5.0).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scanned_by: Vec<String>,
    /// Etapas opcionais registradas pelo núcleo, com estado tipado (desde 0.9.0, ADR-017).
    /// Etapa omitida nunca conta como resultado negativo.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<StageRecord>,
}

/// Estado de uma etapa de análise (desde 0.9.0, ADR-017).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    Completed,
    NotApplicable,
    Disabled,
    Unavailable,
    BudgetExceeded,
    Failed,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct StageRecord {
    /// Identificador estável da etapa (`ml`, `signature`, futuras ferramentas).
    pub stage: String,
    pub status: StageStatus,
    /// Motivo legível do estado; texto do núcleo, nunca do arquivo analisado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Versão da ferramenta externa que produziu a etapa (ADR-017), desde 0.11.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_version: Option<String>,
    /// Duração da etapa em milissegundos (ADR-017), desde 0.11.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct WorkerStats {
    /// Pico de memória comprometida do processo; ausente onde o SO não informa.
    pub peak_memory_bytes: Option<u64>,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
}

impl Subject {
    pub fn new(
        subject_id: impl Into<String>,
        parent_id: Option<String>,
        locator: impl Into<String>,
    ) -> Self {
        Self {
            subject_id: subject_id.into(),
            parent_id,
            locator: locator.into(),
            size: None,
            sha256: None,
            format: Format::Unknown,
            read_status: ReadStatus::IoError,
            bytes_read: 0,
            gaps: Vec::new(),
            pe: None,
            worker: None,
            scanned_by: Vec::new(),
            stages: Vec::new(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct PeInfo {
    pub parser: String,
    pub machine: u16,
    pub is_64: bool,
    pub is_dll: bool,
    pub entry_point_rva: u32,
    /// Presença da tabela de certificados é contexto; não valida a assinatura nem é veredito.
    pub has_certificate_table: bool,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportedLibrary>,
    /// Nomes exportados, até o orçamento de imports (desde 0.9.0).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exports: Vec<String>,
    /// Total de exports declarados, inclusive os não listados (desde 0.9.0).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub exports_total: u32,
    /// Bytes depois da última seção (desde 0.9.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay: Option<Overlay>,
    /// Diretório CLR presente: assembly .NET (desde 0.9.0).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_dotnet: bool,
    /// Cabeçalho Rich do linker da Microsoft presente (desde 0.9.0).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_rich_header: bool,
    /// Tipos de recurso no diretório raiz (desde 0.9.0).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub resource_types: u32,
    /// Anomalias estruturais observadas; contexto, nunca veredito (desde 0.9.0).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anomalies: Vec<PeAnomaly>,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Overlay {
    pub offset: u64,
    pub size: u64,
    /// O overlay é só a tabela de certificados (assinatura no fim do arquivo).
    pub only_certificate: bool,
}

/// Entropia, em milésimos de bit por byte, acima da qual a seção conta como `HighEntropySection`.
/// shortcut: limiar fixo provisório, recalibrar com o Gaming Benchmark (EXP-09).
pub const HIGH_ENTROPY_MILLI: u16 = 7200;
/// Bit de seção executável em `SectionInfo::characteristics`.
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// Anomalia estrutural de PE (desde 0.9.0). Jogos e instaladores legítimos também as têm.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PeAnomaly {
    /// Seção declara dados além do fim do arquivo.
    SectionBeyondEof,
    /// Ponto de entrada fora de todas as seções.
    EntryOutsideSections,
    /// Seção gravável e executável ao mesmo tempo.
    WritableExecutableSection,
    /// Seção com entropia alta: compactada, cifrada ou com dados comprimidos.
    HighEntropySection,
    /// Dados depois da última seção que não são só a assinatura.
    OverlayPresent,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
    /// Entropia de Shannon dos dados no arquivo, em milésimos de bit por byte (0 a 8000).
    /// Ausente quando a seção não tem dados no arquivo (desde 0.9.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entropy_milli: Option<u16>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ImportedLibrary {
    pub dll: String,
    pub functions: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub evidence_id: String,
    pub subject_id: String,
    pub origin: String,
    pub origin_version: String,
    pub category: EvidenceCategory,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indicator: Option<Indicator>,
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
    /// Perfil da análise (`rapido`, `inteligente`, `completo`, `personalizado`; ADR-018), desde
    /// 0.11.0. Ausente em relatórios anteriores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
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
