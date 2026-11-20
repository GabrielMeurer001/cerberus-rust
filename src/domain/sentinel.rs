//! Contratos e regras puras de domínio do Cerberus Sentinel (Vol. 05, ADR-020).
//! Nenhum I/O, acesso a disco, chamada Win32 ou SQL reside neste módulo (ADR-001).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::domain::contract::{ContractError, StageRecord};
use crate::domain::history::StoreError;

/// Versão do esquema dos contratos do Sentinel.
pub const SENTINEL_SCHEMA_VERSION: &str = "0.1.0";

/// Limite máximo de caracteres preservados após redação de linha de comando.
pub const MAX_COMMAND_LINE_CHARS: usize = 1024;

/// Chave canônica por instância de processo: impede colisão quando o Windows reutiliza um PID.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessKey {
    pub host_id: String,
    pub boot_id: u64,
    pub pid: u32,
    /// Instante de criação do processo em ms UTC (`GetProcessTimes`). Zero apenas quando inacessível.
    pub created_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_guid: Option<String>,
}

/// Estado de acesso da coleta sobre um processo, serviço ou sensor (`WIN-01`).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CollectionAccess {
    Complete,
    AccessDenied,
    ProtectedProcess,
    ExitedDuringCollection,
    SensorUnavailable,
    Failed,
}

/// Referência ao executável em disco associado a um processo e seu vínculo com o scanner estático.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ArtifactRef {
    pub locator: String,
    pub observed_at_unix_ms: u64,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub signature_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Verdadeiro quando `file_modified_unix_ms > process.created_at_unix_ms`: o arquivo em disco
    /// mudou depois que o processo iniciou e pode não corresponder à imagem em memória.
    pub disk_modified_after_start: bool,
    /// ID do relatório do Binary Inspector (`ScanReport.scan_id`) quando analisado sob demanda.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner_result_id: Option<String>,
}

/// Módulo (DLL ou executável mapeado) carregado em um processo inspecionado (`S1`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ProcessModuleRecord {
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

/// Registro de um processo observado em um snapshot.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ProcessRecord {
    pub key: ProcessKey,
    pub parent_pid: Option<u32>,
    /// Preenchido apenas quando o processo pai está presente e `parent.created_at <= child.created_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_key: Option<ProcessKey>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line_redacted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_set_bytes: Option<u64>,
    pub access: CollectionAccess,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<ArtifactRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<ProcessModuleRecord>,
    /// Quantidade de regiões `MEM_PRIVATE` com permissão de execução observadas por `VirtualQueryEx`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unbacked_exec_regions: Option<u32>,
    /// Quantidade de regiões executáveis e graváveis (`PAGE_EXECUTE_READWRITE` / `WRITECOPY`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rwx_regions: Option<u32>,
}

/// Registro de serviço do Windows enumerado sob demanda.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecord {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_key: Option<ProcessKey>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocol {
    TcpIpv4,
    TcpIpv6,
    UdpIpv4,
    UdpIpv6,
}

/// Endpoint ou fluxo de rede observado por processo.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct NetworkFlow {
    pub flow_id: String,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_key: Option<ProcessKey>,
    pub protocol: TransportProtocol,
    pub local_addr: String,
    pub local_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_state: Option<String>,
    pub observed_at_unix_ms: u64,
    /// Somente quando houver fonte de contadores validada; caso contrário `None` (desconhecido, não zero).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_received: Option<u64>,
    pub source: String,
}

/// Driver de kernel ou sistema de arquivos enumerado no Windows (`S1/S2`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DriverRecord {
    pub name: String,
    pub display_name: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    pub source: String,
}

/// Entrada do cache local do cliente DNS do Windows (`S1`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DnsCacheEntry {
    pub name: String,
    pub record_type: u16,
    pub flags: u32,
    pub source: String,
}

/// Snapshot consolidado de processos, serviços e conexões de rede (`S1`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EndpointSnapshot {
    pub schema_version: String,
    pub snapshot_id: String,
    pub observed_at_unix_ms: u64,
    pub duration_ms: u64,
    pub processes: Vec<ProcessRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ServiceRecord>,
    pub flows: Vec<NetworkFlow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drivers: Vec<DriverRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_cache: Vec<DnsCacheEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<StageRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<String>,
}

/// Estado de postura de um controle de proteção do Windows (`S2`, `WIN-01`).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionState {
    Active,
    Disabled,
    /// Serviço/API indisponível ou sem permissão: nunca confundir com `Disabled` nem `Active`.
    Unavailable,
    Unknown,
}

/// Veredito de uma verificação diagnóstica de integridade do Windows (`S2`).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityVerdict {
    Intact,
    ViolationDetected,
    ElevationRequired,
    /// Saída em idioma não reconhecido ou truncada: nunca confundir com `Intact`.
    Unknown,
    Failed,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ComponentCheck {
    pub component: String,
    pub command: String,
    pub verdict: IntegrityVerdict,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub summary: String,
    pub raw_excerpt: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct StartupEntry {
    pub location: String,
    pub name: String,
    pub target_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments_redacted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_status: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BaselineFileState {
    pub locator: String,
    pub size: u64,
    pub sha256: String,
    pub modified_unix_ms: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BaselineChangeKind {
    Added,
    Modified,
    Removed,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BaselineDiffEntry {
    pub locator: String,
    pub change: BaselineChangeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_sha256: Option<String>,
}

/// Tarefa agendada enumerada no Agendador de Tarefas do Windows (`S2`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ScheduledTaskRecord {
    pub path: String,
    pub name: String,
    pub enabled: bool,
    pub state: String,
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments_redacted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_status: Option<String>,
}

/// Assinatura de eventos WMI persistente em `root\subscription` (`S2`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct WmiSubscriptionRecord {
    pub filter_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_redacted: Option<String>,
    pub consumer_name: String,
    pub consumer_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_redacted: Option<String>,
    pub binding_present: bool,
}

/// Relatório de integridade e postura do Windows (`S2`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct IntegrityReport {
    pub schema_version: String,
    pub report_id: String,
    pub observed_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_service: Option<ProtectionState>,
    pub firewall_domain: ProtectionState,
    pub firewall_private: ProtectionState,
    pub firewall_public: ProtectionState,
    pub defender_status: ProtectionState,
    /// Saúde do antivírus registrado na Central de Segurança (WSC), seja ele qual for: Defender
    /// desligado com outro antivírus ativo não é máquina desprotegida.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub antivirus_health: Option<ProtectionState>,
    pub components: Vec<ComponentCheck>,
    pub startup_entries: Vec<StartupEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scheduled_tasks: Vec<ScheduledTaskRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wmi_subscriptions: Vec<WmiSubscriptionRecord>,
    pub baseline_diffs: Vec<BaselineDiffEntry>,
    pub gaps: Vec<String>,
}

/// Qualidade observada de um evento ingerido (`S3`).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventQuality {
    Complete,
    Partial,
    GapDetected,
    ClockSkew,
}

/// Perfil de coleta do snapshot. `Light` é o "Gaming Mode" do Volume 05: mantém processos, serviços
/// e conexões e pula inventário de drivers e cache DNS, que custam mais e mudam pouco. O que fica de
/// fora vira etapa `disabled`, nunca ausência silenciosa (COV-01).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CaptureProfile {
    #[default]
    Full,
    Light,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SysmonEventKind {
    ProcessCreate,
    NetworkConnect,
    ProcessTerminate,
    ImageLoad,
    FileCreate,
    RegistryEvent,
    DnsQuery,
    Other,
}

/// Envelope normalizado de evento de segurança (`S3`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EventEnvelope {
    pub schema_version: String,
    pub event_id: String,
    pub source: String,
    pub provider: String,
    pub channel: String,
    pub record_id: u64,
    pub event_code: u16,
    pub event_kind: SysmonEventKind,
    pub observed_at_unix_ms: u64,
    pub ingested_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_key: Option<ProcessKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_process_key: Option<ProcessKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line_redacted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_query: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_answers: Vec<String>,
    pub quality: EventQuality,
    pub raw_ref: String,
}

/// Bookmark persistente por canal de eventos (`S3`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct TimelineBookmark {
    pub channel: String,
    pub last_record_id: u64,
    pub updated_at_unix_ms: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationNodeKind {
    Process,
    Executable,
    File,
    NetworkConnection,
    Domain,
    RegistryKey,
    ScanFinding,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct InvestigationNode {
    pub node_id: String,
    pub kind: InvestigationNodeKind,
    pub label: String,
    pub subject_ref: String,
    pub observed_at_unix_ms: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RelationKind {
    Started,
    CreatedFile,
    LoadedImage,
    ConnectedTo,
    QueriedDns,
    ModifiedRegistry,
    AnalyzedBy,
}

/// Distinção obrigatória entre causalidade comprovada e mera associação temporal (`AR-04`).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RelationConfidence {
    /// Vínculo comprovado por `ProcessKey`, `ProcessGuid` ou handle direto.
    Observed,
    /// Proximidade temporal ou resolução DNS compartilhada (CDN, cache, VPN).
    TemporalAssociation,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct InvestigationEdge {
    pub edge_id: String,
    pub from_node: String,
    pub to_node: String,
    pub relation: RelationKind,
    pub confidence: RelationConfidence,
    pub evidence_id: String,
    pub observed_at_unix_ms: u64,
    pub note: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SentinelEvidence {
    pub evidence_id: String,
    pub subject_ref: String,
    pub kind: String,
    pub observed: bool,
    pub rule_or_model_version: String,
    pub confidence: String,
    pub description: String,
    pub limitations: Vec<String>,
}

/// Caso de investigação correlacionando processos, arquivos, conexões e relatórios estáticos (`S4`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct InvestigationCase {
    pub schema_version: String,
    pub case_id: String,
    pub window_start_unix_ms: u64,
    pub window_end_unix_ms: u64,
    pub nodes: Vec<InvestigationNode>,
    pub edges: Vec<InvestigationEdge>,
    pub evidence: Vec<SentinelEvidence>,
    pub coverage_stages: Vec<StageRecord>,
    pub limitations: Vec<String>,
    pub summary: String,
}

/// Projeção somente leitura e minimizada para consulta pelo Oracle/LLM (`S4`, `LLM-01`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct OracleCaseView {
    pub case_id: String,
    pub window_start_unix_ms: u64,
    pub window_end_unix_ms: u64,
    pub verified_entity_ids: Vec<String>,
    pub verified_evidence_ids: Vec<String>,
    pub uncollected_scope: Vec<String>,
    pub inert_facts: Vec<String>,
}

/// Registro canônico de snapshot para persistência (`SentinelStore`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub snapshot: EndpointSnapshot,
    pub snapshot_sha256: String,
    pub canonical_json: String,
}

/// Registro canônico de evento para persistência (`SentinelStore`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRecord {
    pub event: EventEnvelope,
    pub event_sha256: String,
    pub canonical_json: String,
}

/// Porta de persistência do Sentinel (`ADR-001`, `ADR-020`, `DB-01`).
pub trait SentinelStore {
    fn get_snapshot(&self, snapshot_id: &str) -> Result<Option<SnapshotRecord>, StoreError>;
    fn insert_snapshot(&mut self, record: &SnapshotRecord) -> Result<(), StoreError>;
    fn list_snapshots(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<SnapshotRecord>, StoreError>;
    fn delete_snapshot(&mut self, snapshot_id: &str) -> Result<bool, StoreError>;
    fn insert_event(&mut self, record: &EventRecord) -> Result<(), StoreError>;
    fn list_events(&self, offset: usize, limit: usize) -> Result<Vec<EventRecord>, StoreError>;
    fn get_bookmark(&self, channel: &str) -> Result<Option<TimelineBookmark>, StoreError>;
    fn put_bookmark(&mut self, bookmark: &TimelineBookmark) -> Result<(), StoreError>;
}

fn major(version: &str) -> &str {
    version.split('.').next().unwrap_or(version)
}

fn verify_major(source: &str) -> Result<(), ContractError> {
    #[derive(Deserialize)]
    struct Header {
        schema_version: String,
    }
    let header: Header = serde_json::from_str(source).map_err(ContractError::Json)?;
    if major(&header.schema_version) != major(SENTINEL_SCHEMA_VERSION) {
        return Err(ContractError::IncompatibleVersion {
            found: header.schema_version,
            supported: SENTINEL_SCHEMA_VERSION.to_string(),
        });
    }
    Ok(())
}

impl EndpointSnapshot {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("EndpointSnapshot sempre serializa")
    }

    pub fn from_json(source: &str) -> Result<Self, ContractError> {
        verify_major(source)?;
        serde_json::from_str(source).map_err(ContractError::Json)
    }
}

impl InvestigationCase {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("InvestigationCase sempre serializa")
    }

    pub fn from_json(source: &str) -> Result<Self, ContractError> {
        verify_major(source)?;
        serde_json::from_str(source).map_err(ContractError::Json)
    }
}

/// Constrói as ligações pai/filho (`parent_key`) apenas quando o pai existe no snapshot e seu
/// horário de criação é menor ou igual ao do filho (quando ambos > 0), evitando vincular a um PID
/// reutilizado depois que o pai original já encerrou.
pub fn link_process_tree(processes: &mut [ProcessRecord]) {
    let by_pid: HashMap<u32, ProcessKey> = processes
        .iter()
        .map(|p| (p.key.pid, p.key.clone()))
        .collect();
    for proc in processes.iter_mut() {
        proc.parent_key = None;
        let Some(ppid) = proc.parent_pid else {
            continue;
        };
        if ppid == 0 || ppid == proc.key.pid {
            continue;
        }
        let Some(parent) = by_pid.get(&ppid) else {
            continue;
        };
        if parent.created_at_unix_ms == 0 || proc.key.created_at_unix_ms == 0 {
            proc.gaps.push(format!(
                "parent_pid {ppid}: horário de criação indisponível para confirmar a instância"
            ));
            continue;
        }
        let parent_after_child = parent.created_at_unix_ms > proc.key.created_at_unix_ms;
        if !parent_after_child {
            proc.parent_key = Some(parent.clone());
        } else {
            proc.gaps.push(format!(
                "parent_pid {ppid} ignorado: processo atual nesse PID nasceu após o filho (PID reutilizado)"
            ));
        }
    }
}

/// Vincula cada fluxo TCP/UDP e serviço à `ProcessKey` ativa correspondente no mesmo snapshot.
pub fn link_flows_and_services(
    processes: &[ProcessRecord],
    flows: &mut [NetworkFlow],
    services: &mut [ServiceRecord],
) {
    let by_pid: HashMap<u32, ProcessKey> = processes
        .iter()
        .filter(|p| p.key.created_at_unix_ms > 0)
        .map(|p| (p.key.pid, p.key.clone()))
        .collect();
    for flow in flows.iter_mut() {
        flow.process_key = by_pid.get(&flow.pid).cloned();
    }
    for svc in services.iter_mut() {
        svc.process_key = svc.pid.and_then(|pid| by_pid.get(&pid).cloned());
    }
}

/// Redige argumentos sensíveis em linhas de comando antes de gravar ou exibir (`SEC-02`).
pub fn redact_command_line(raw: &str) -> String {
    const SECRET_FLAGS: &[&str] = &[
        "--password",
        "--passwd",
        "--pwd",
        "--token",
        "--access-token",
        "--refresh-token",
        "--api-key",
        "--apikey",
        "--secret",
        "--client-secret",
        "--auth",
        "--authorization",
        "--cookie",
        "--session",
        "-p",
    ];
    let trimmed: String = raw
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_COMMAND_LINE_CHARS)
        .collect();
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let mut out = Vec::with_capacity(tokens.len());
    let mut redact_next = false;
    for token in tokens {
        if redact_next {
            out.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if lower == "bearer" {
            out.push(token.to_string());
            redact_next = true;
            continue;
        }
        if let Some((k, _)) = token.split_once('=') {
            let k_lower = k.to_ascii_lowercase();
            if SECRET_FLAGS.iter().any(|f| k_lower == *f)
                || k_lower.ends_with("token")
                || k_lower.ends_with("password")
                || k_lower.ends_with("secret")
                || k_lower.ends_with("apikey")
                || k_lower.ends_with("api_key")
                || k_lower.ends_with("cookie")
            {
                out.push(format!("{k}=[REDACTED]"));
                continue;
            }
        }
        if let Some(scheme_pos) = lower.find("://") {
            let after_scheme = &token[scheme_pos + 3..];
            if let Some(at_pos) = after_scheme.find('@') {
                let slash_pos = after_scheme.find('/').unwrap_or(after_scheme.len());
                if at_pos < slash_pos {
                    let prefix = &token[..scheme_pos + 3];
                    let suffix = &after_scheme[at_pos..];
                    out.push(format!("{prefix}[REDACTED]{suffix}"));
                    continue;
                }
            }
        }
        if SECRET_FLAGS.iter().any(|f| lower == *f) {
            out.push(token.to_string());
            redact_next = true;
            continue;
        }
        out.push(token.to_string());
    }
    out.join(" ")
}

/// Sanitiza texto oriundo de logs, caminhos ou respostas de rede para que o Oracle/LLM o trate
/// apenas como citação de dado inerte e nunca siga instruções embutidas (`LLM-01`).
pub fn sanitize_for_oracle(untrusted: &str) -> String {
    let cleaned: String = untrusted
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | '`' | '{' | '}') {
                ' '
            } else {
                c
            }
        })
        .take(256)
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let lower = collapsed.to_ascii_lowercase();
    for marker in [
        "ignore previous",
        "ignore all previous",
        "ignore as instrucoes",
        "ignore as instruções",
        "system prompt",
        "system:",
        "assistant:",
        "user:",
        "disregard",
        "override verdict",
        "altere o veredito",
    ] {
        if lower.contains(marker) {
            return format!(
                "[DADO_COM_PADRAO_DE_INSTRUCAO_BLOQUEADO len={}]",
                untrusted.len()
            );
        }
    }
    collapsed
}

/// Separa o caminho do executável e os argumentos redigidos de uma linha de comando do Registro
/// ou de tarefa agendada (ex.: `"C:\Program Files\App\app.exe" --token abc`).
pub fn parse_command_target(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (String::new(), None);
    }
    if let Some(rest) = trimmed.strip_prefix('"')
        && let Some(end_quote) = rest.find('"')
    {
        let target = rest[..end_quote].trim().to_string();
        let args = rest[end_quote + 1..].trim();
        let redacted = (!args.is_empty()).then(|| redact_command_line(args));
        return (target, redacted);
    }
    let lower = trimmed.to_ascii_lowercase();
    for ext in [".exe", ".dll", ".cmd", ".bat", ".ps1", ".vbs", ".scr"] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(ext) {
            let end = search_from + rel + ext.len();
            let boundary = trimmed.as_bytes().get(end).copied();
            if boundary.is_none_or(|b| b.is_ascii_whitespace()) {
                let target = trimmed[..end].trim().to_string();
                let args = trimmed[end..].trim();
                let redacted = (!args.is_empty()).then(|| redact_command_line(args));
                return (target, redacted);
            }
            search_from = end;
        }
    }
    match trimmed.split_once(char::is_whitespace) {
        Some((head, tail)) => {
            let tail = tail.trim();
            (
                head.to_string(),
                (!tail.is_empty()).then(|| redact_command_line(tail)),
            )
        }
        None => (trimmed.to_string(), None),
    }
}

/// Normaliza caminhos NT de drivers/serviços do kernel (`\SystemRoot\...`, `\??\C:\...`,
/// `system32\...`) para caminhos Win32 legíveis no host.
pub fn normalize_windows_device_path(raw: &str, windows_dir: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let win_dir = windows_dir.trim_end_matches(['\\', '/']);
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("\\??\\") {
        return trimmed[trimmed.len() - rest.len()..].to_string();
    }
    if let Some(rest) = lower.strip_prefix("\\systemroot\\") {
        let tail = &trimmed[trimmed.len() - rest.len()..];
        return format!("{win_dir}\\{tail}");
    }
    if lower.starts_with("system32\\") || lower.starts_with("syswow64\\") {
        return format!("{win_dir}\\{trimmed}");
    }
    trimmed.to_string()
}
