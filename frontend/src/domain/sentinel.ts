import { adaptReport, type ScanReport, type StageRecord } from './contracts'

export const SENTINEL_VERSION = '0.1.0'

export const accessLabels = {
  complete: 'Leitura completa',
  access_denied: 'Acesso negado',
  protected_process: 'Processo protegido',
  exited_during_collection: 'Encerrou na coleta',
  sensor_unavailable: 'Sensor indisponível',
  failed: 'Falhou',
} as const
export type CollectionAccess = keyof typeof accessLabels

export const protocolLabels = {
  tcp_ipv4: 'TCP IPv4',
  tcp_ipv6: 'TCP IPv6',
  udp_ipv4: 'UDP IPv4',
  udp_ipv6: 'UDP IPv6',
} as const
export type TransportProtocol = keyof typeof protocolLabels

export const protectionLabels = {
  active: 'Ativo',
  disabled: 'Desativado',
  unavailable: 'Indisponível',
  unknown: 'Desconhecido',
} as const
export type ProtectionState = keyof typeof protectionLabels

export const verdictLabels = {
  intact: 'Íntegro (verificado)',
  violation_detected: 'Violação detectada',
  elevation_required: 'Requer elevação',
  unknown: 'Resultado desconhecido',
  failed: 'Falha na verificação',
} as const
export type IntegrityVerdict = keyof typeof verdictLabels

export const confidenceLabels = {
  observed: 'Causalidade observada',
  temporal_association: 'Associação temporal',
} as const
export type RelationConfidence = keyof typeof confidenceLabels

export interface ProcessKey {
  host_id: string
  boot_id: number
  pid: number
  created_at_unix_ms: number
  process_guid?: string
}

export interface ArtifactRef {
  locator: string
  observed_at_unix_ms: number
  size: number | null
  sha256: string | null
  signature_status: string | null
  signer?: string
  disk_modified_after_start: boolean
  scanner_result_id?: string
}

export interface ProcessRecord {
  key: ProcessKey
  parent_pid: number | null
  parent_key?: ProcessKey
  name: string
  image_path?: string
  command_line_redacted?: string
  user_time_ms?: number
  kernel_time_ms?: number
  working_set_bytes?: number
  access: CollectionAccess
  gaps?: string[]
  artifact?: ArtifactRef
}

export interface ServiceRecord {
  name: string
  display_name: string
  state: string
  pid: number | null
  process_key?: ProcessKey
}

export interface NetworkFlow {
  flow_id: string
  pid: number
  process_key?: ProcessKey
  protocol: TransportProtocol
  local_addr: string
  local_port: number
  remote_addr?: string
  remote_port?: number
  tcp_state?: string
  observed_at_unix_ms: number
  bytes_sent?: number
  bytes_received?: number
  source: string
}

export interface EndpointSnapshot {
  schema_version: string
  snapshot_id: string
  observed_at_unix_ms: number
  duration_ms: number
  processes: ProcessRecord[]
  services?: ServiceRecord[]
  flows: NetworkFlow[]
  stages?: StageRecord[]
  gaps?: string[]
}

export interface ComponentCheck {
  component: string
  command: string
  verdict: IntegrityVerdict
  exit_code: number | null
  duration_ms: number
  summary: string
  raw_excerpt: string
}

export interface StartupEntry {
  location: string
  name: string
  target_path: string
  arguments_redacted?: string
  sha256?: string
  signature_status?: string
}

export interface BaselineDiffEntry {
  locator: string
  change: 'added' | 'modified' | 'removed'
  before_sha256?: string
  after_sha256?: string
}

export interface IntegrityReport {
  schema_version: string
  report_id: string
  observed_at_unix_ms: number
  firewall_domain: ProtectionState
  firewall_private: ProtectionState
  firewall_public: ProtectionState
  defender_status: ProtectionState
  components: ComponentCheck[]
  startup_entries: StartupEntry[]
  baseline_diffs: BaselineDiffEntry[]
  gaps: string[]
}

export interface InvestigationNode {
  node_id: string
  kind: 'process' | 'executable' | 'file' | 'network_connection' | 'domain' | 'registry_key' | 'scan_finding'
  label: string
  subject_ref: string
  observed_at_unix_ms: number
}

export interface InvestigationEdge {
  edge_id: string
  from_node: string
  to_node: string
  relation: 'started' | 'created_file' | 'loaded_image' | 'connected_to' | 'queried_dns' | 'modified_registry' | 'analyzed_by'
  confidence: RelationConfidence
  evidence_id: string
  observed_at_unix_ms: number
  note: string
}

export interface SentinelEvidence {
  evidence_id: string
  subject_ref: string
  kind: string
  observed: boolean
  rule_or_model_version: string
  confidence: string
  description: string
  limitations: string[]
}

export interface InvestigationCase {
  schema_version: string
  case_id: string
  window_start_unix_ms: number
  window_end_unix_ms: number
  nodes: InvestigationNode[]
  edges: InvestigationEdge[]
  evidence: SentinelEvidence[]
  coverage_stages: StageRecord[]
  limitations: string[]
  summary: string
}

export interface OracleCaseView {
  case_id: string
  window_start_unix_ms: number
  window_end_unix_ms: number
  verified_entity_ids: string[]
  verified_evidence_ids: string[]
  uncollected_scope: string[]
  inert_facts: string[]
}

export interface SentinelPort {
  captureSnapshot(): Promise<EndpointSnapshot>
  inspectPid(pid: number): Promise<{ process: ProcessRecord; flows: NetworkFlow[] }>
  scanPid(pid: number): Promise<{ process: ProcessRecord; report: ScanReport }>
  collectIntegrity(): Promise<IntegrityReport>
  sampleCase(): Promise<{ caseData: InvestigationCase; oracleView: OracleCaseView }>
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

export function adaptEndpointSnapshot(value: unknown): EndpointSnapshot {
  if (!isRecord(value) || typeof value.schema_version !== 'string' || !/^\d+\.\d+\.\d+$/.test(value.schema_version)) {
    throw new Error('O snapshot do Sentinel não possui versão válida.')
  }
  if (value.schema_version.split('.')[0] !== SENTINEL_VERSION.split('.')[0]) {
    throw new Error('A versão do snapshot do Sentinel é incompatível com esta interface.')
  }
  if (typeof value.snapshot_id !== 'string' || typeof value.observed_at_unix_ms !== 'number' ||
      !Array.isArray(value.processes) || !Array.isArray(value.flows)) {
    throw new Error('O snapshot do Sentinel está incompleto.')
  }
  return value as unknown as EndpointSnapshot
}

export function adaptScanPair(value: unknown): { process: ProcessRecord; report: ScanReport } {
  if (!isRecord(value) || !isRecord(value.process)) {
    throw new Error('Resposta de análise de processo inválida.')
  }
  return {
    process: value.process as unknown as ProcessRecord,
    report: adaptReport(value.report),
  }
}

/** Calcula profundidade na árvore pai/filho usando `parent_key` validada pelo núcleo. */
export function buildProcessHierarchy(processes: ProcessRecord[]): { record: ProcessRecord; depth: number }[] {
  const byPid = new Map<number, ProcessRecord>()
  for (const proc of processes) byPid.set(proc.key.pid, proc)

  function depthOf(proc: ProcessRecord): number {
    let depth = 0
    let curr = proc
    const seen = new Set<number>([curr.key.pid])
    while (curr.parent_key && depth < 8) {
      const parent = byPid.get(curr.parent_key.pid)
      if (!parent || seen.has(parent.key.pid)) break
      if (parent.key.created_at_unix_ms > 0 && curr.key.created_at_unix_ms > 0 &&
          parent.key.created_at_unix_ms > curr.key.created_at_unix_ms) {
        break
      }
      seen.add(parent.key.pid)
      depth += 1
      curr = parent
    }
    return depth
  }

  return processes.map(record => ({ record, depth: depthOf(record) }))
}

export function filterProcesses(
  processes: ProcessRecord[],
  query: string,
  accessFilter: 'all' | 'complete' | 'restricted',
): ProcessRecord[] {
  const needle = query.trim().toLowerCase()
  return processes.filter(proc => {
    if (accessFilter === 'complete' && proc.access !== 'complete') return false
    if (accessFilter === 'restricted' && proc.access === 'complete') return false
    if (!needle) return true
    return proc.name.toLowerCase().includes(needle) ||
      String(proc.key.pid).includes(needle) ||
      (proc.image_path?.toLowerCase().includes(needle) ?? false)
  })
}
