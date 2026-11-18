export const REPORT_VERSION = '0.7.0'
export const STREAM_VERSION = 1

export const assessmentLabels = {
  threat_identified: 'Ameaça identificada',
  suspicious: 'Suspeito',
  no_evidence_detected: 'Ausência de evidências detectadas',
  inconclusive: 'Inconclusiva',
}
export type Assessment = keyof typeof assessmentLabels

export const coverageLabels = {
  complete: 'Leitura completa',
  partial: 'Leitura parcial',
  encrypted: 'Criptografado',
  unsupported: 'Formato não suportado',
  budget_exceeded: 'Limite de análise',
  parser_error: 'Erro de análise',
  io_error: 'Erro de leitura',
  cancelled: 'Cancelado',
}
export type ReadStatus = keyof typeof coverageLabels

/** Formatos do `ScanReport` (7z e RAR desde o esquema 0.7.0, ADR-013). */
export const formatLabels = {
  pe: 'PE',
  zip: 'ZIP',
  seven_zip: '7z',
  rar: 'RAR',
  unknown: 'Desconhecido',
}
export type Format = keyof typeof formatLabels
export const isArchive = (format: Format) => format === 'zip' || format === 'seven_zip' || format === 'rar'

export const stateLabels = {
  created: 'Preparando varredura',
  running: 'Em andamento',
  completed: 'Concluída',
  completed_with_errors: 'Concluída com erros',
  cancelled: 'Cancelada',
  failed: 'Falhou',
}
export type ScanState = keyof typeof stateLabels

export interface Subject {
  subject_id: string
  parent_id: string | null
  locator: string
  size: number | null
  sha256: string | null
  format: Format
  read_status: ReadStatus
  bytes_read: number
  gaps: string[]
}

export interface Evidence {
  evidence_id: string
  subject_id: string
  origin: string
  origin_version: string
  category: 'observation' | 'inference'
  description: string
}

export interface Finding {
  finding_id: string
  subject_id: string
  policy_version: string
  assessment: Assessment
  engines_applied: string[]
  evidence_refs: string[]
  reason: string
}

export interface ScanReport {
  schema_version: string
  scan_id: string
  tool_version: string
  policy_version: string
  started_unix_ms: number
  duration_ms: number
  subjects: Subject[]
  evidence: Evidence[]
  findings: Finding[]
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)
const isText = (value: unknown): value is string => typeof value === 'string'
const isCount = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
const isList = <T>(value: unknown, check: (item: unknown) => item is T): value is T[] =>
  Array.isArray(value) && value.every(check)
const isKey = <T extends object>(value: unknown, labels: T): value is keyof T =>
  isText(value) && Object.hasOwn(labels, value)
const isSubject = (value: unknown): value is Subject =>
  isRecord(value) && isText(value.subject_id) && (isText(value.parent_id) || value.parent_id === null) &&
  isText(value.locator) && (isCount(value.size) || value.size === null) &&
  (isText(value.sha256) || value.sha256 === null) && isKey(value.read_status, coverageLabels) &&
  isKey(value.format, formatLabels) &&
  isCount(value.bytes_read) && isList(value.gaps, isText)
const isEvidence = (value: unknown): value is Evidence =>
  isRecord(value) && isText(value.evidence_id) && isText(value.subject_id) && isText(value.origin) &&
  isText(value.origin_version) && (value.category === 'observation' || value.category === 'inference') &&
  isText(value.description)
const isFinding = (value: unknown): value is Finding =>
  isRecord(value) && isText(value.finding_id) && isText(value.subject_id) && isText(value.policy_version) &&
  isKey(value.assessment, assessmentLabels) && isList(value.engines_applied, isText) &&
  isList(value.evidence_refs, isText) && isText(value.reason)

export function adaptReport(value: unknown): ScanReport {
  if (!isRecord(value) || !isText(value.schema_version) || !/^\d+\.\d+\.\d+$/.test(value.schema_version)) {
    throw new Error('O relatório não tem uma versão válida.')
  }
  if (value.schema_version.split('.')[0] !== REPORT_VERSION.split('.')[0]) {
    throw new Error('A versão do relatório é incompatível com esta interface.')
  }
  const { schema_version, scan_id, tool_version, policy_version, started_unix_ms, duration_ms, subjects, evidence, findings } = value
  if (!isText(scan_id) || !isText(tool_version) || !isText(policy_version) ||
    !isCount(started_unix_ms) || !isCount(duration_ms) || !isList(subjects, isSubject) ||
    !isList(evidence, isEvidence) || !isList(findings, isFinding)) {
    throw new Error('O relatório está incompleto ou contém campos inválidos.')
  }
  return { schema_version, scan_id, tool_version, policy_version, started_unix_ms, duration_ms, subjects, evidence, findings }
}

export type NodeKind = 'file' | 'object' | 'evidence' | 'finding'
export const nodeLabels: Record<NodeKind, string> = {
  file: 'Arquivo', object: 'Objeto interno', evidence: 'Evidência', finding: 'Achado',
}
export interface GraphNode {
  id: string
  subjectId: string
  evidenceId?: string
  kind: NodeKind
  label: string
}
export interface Relation {
  id: string
  from: string
  to: string
  label: 'contém' | 'observado em' | 'sustenta'
  origin: string
}
export interface ScanEvent {
  seq: number
  elapsedMs: number
  title: string
  detail: string
  tone: 'info' | 'success' | 'warning' | 'danger'
  subjectId?: string
  evidenceId?: string
}
export interface Review {
  explanation: string
  reference: string
  guidance: string
}
export interface Session {
  id: string
  selections: string[]
  title: string
  started: number
  elapsedMs: number
  state: ScanState
  phase: 'Preparação' | 'Enumeração' | 'Análise estática' | 'Consolidação'
  total: number | null
  examined: number
  reason?: string
}
export interface Packet {
  version: number
  scanId: string
  seq: number
  session: Session
  subjects: Subject[]
  evidence: Evidence[]
  findings: Finding[]
  nodes: GraphNode[]
  relations: Relation[]
  events: ScanEvent[]
}
export interface ScanResult {
  report: unknown
  reviews: Record<string, Review>
  graph: Pick<Packet, 'nodes' | 'relations'>
}
export interface HistoryEntry {
  session: Session
  attention: number
  complete: number
  count: number
}

export function isActive(session: Session) {
  return session.state === 'created' || session.state === 'running'
}

export function fileName(locator: string) {
  return locator.split(/[\\/]/).pop() || locator
}

export function applyPacket(base: Packet, next: Packet): Packet {
  if (next.version !== STREAM_VERSION || next.scanId !== base.scanId || next.session.id !== next.scanId ||
      !Number.isSafeInteger(next.seq) || next.seq < 0) {
    throw new Error('Evento de sessão inválido.')
  }
  if (next.seq <= base.seq) return base
  if (next.seq !== base.seq + 1) throw new Error('Lacuna na sequência de eventos.')
  if (!isActive(base.session) || next.session.examined < base.session.examined ||
      next.session.elapsedMs < base.session.elapsedMs ||
      (base.session.total !== null && next.session.total !== base.session.total)) {
    throw new Error('Transição de sessão inválida.')
  }
  return {
    ...next,
    subjects: [...base.subjects, ...next.subjects],
    evidence: [...base.evidence, ...next.evidence],
    findings: [...base.findings, ...next.findings],
    nodes: [...base.nodes, ...next.nodes],
    relations: [...base.relations, ...next.relations],
    events: [...base.events, ...next.events],
  }
}

export function summarize(session: Session, data: Pick<Packet, 'subjects' | 'findings'>): HistoryEntry {
  return {
    session,
    attention: data.findings.filter(item => item.assessment === 'threat_identified' || item.assessment === 'suspicious').length,
    complete: data.subjects.filter(item => item.read_status === 'complete').length,
    count: data.subjects.length,
  }
}
