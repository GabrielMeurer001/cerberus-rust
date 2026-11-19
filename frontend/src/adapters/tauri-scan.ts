import { invoke } from '@tauri-apps/api/core'
import { open } from '@tauri-apps/plugin-dialog'
import {
  adaptReport, assessmentLabels, fileName, isActive, STREAM_VERSION, summarize,
  type GraphNode, type Packet, type Relation, type ScanReport, type Session,
} from '../domain/contracts'
import type { ScanPort } from '../domain/port'
import type { Scenario } from './simulator'

/** Verdadeiro dentro do shell Tauri (F4, ADR-014); no navegador fica o simulador. */
export const isDesktop = () => typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window

type Listener = (packet: Packet) => void

/** Grafo derivado só do relatório: contém (pai → filho), observado em e sustenta. */
export function graphFromReport(report: ScanReport): Pick<Packet, 'nodes' | 'relations'> {
  const nodes: GraphNode[] = [
    ...report.subjects.map(s => ({
      id: 'n-' + s.subject_id, subjectId: s.subject_id, kind: s.parent_id ? 'object' as const : 'file' as const,
      label: fileName(s.locator),
    })),
    ...report.evidence.map(e => ({
      id: 'n-' + e.evidence_id, subjectId: e.subject_id, evidenceId: e.evidence_id, kind: 'evidence' as const, label: e.origin,
    })),
    ...report.findings.map(f => ({
      id: 'n-' + f.finding_id, subjectId: f.subject_id, kind: 'finding' as const, label: assessmentLabels[f.assessment],
    })),
  ]
  const relations: Relation[] = [
    ...report.subjects.filter(s => s.parent_id).map(s => ({
      id: 'r-contem-' + s.subject_id, from: 'n-' + s.parent_id, to: 'n-' + s.subject_id, label: 'contém' as const, origin: 'leitor de contêiner',
    })),
    ...report.evidence.map(e => ({
      id: 'r-obs-' + e.evidence_id, from: 'n-' + e.evidence_id, to: 'n-' + e.subject_id, label: 'observado em' as const, origin: e.origin,
    })),
    ...report.findings.flatMap(f => f.evidence_refs.map(ref => ({
      id: 'r-sus-' + f.finding_id + '-' + ref, from: 'n-' + ref, to: 'n-' + f.finding_id, label: 'sustenta' as const, origin: f.policy_version,
    }))),
  ]
  return { nodes, relations }
}

/** Linha de `history_list`: contagens calculadas no núcleo sobre os valores gravados. */
interface HistoryRow {
  scan_id: string
  started_unix_ms: number
  duration_ms: number
  files: string[]
  attention: number
  complete: number
  count: number
  errors: boolean
}

function finishedSession(id: string, files: string[], started: number, elapsedMs: number, count: number, errors: boolean): Session {
  const rest = files.length > 1 ? ` e mais ${files.length - 1}` : ''
  return {
    id, selections: files, title: (files[0] ? fileName(files[0]) : 'Análise') + rest, started, elapsedMs,
    state: errors ? 'completed_with_errors' : 'completed', phase: 'Consolidação', total: count, examined: count,
  }
}

interface Run {
  data: Packet
  deltas: Packet[]
  listeners: Set<Listener>
  report?: ScanReport
}

/** Porta real: cada análise é uma chamada ao núcleo Rust, com o worker contido (ADR-009). */
export class TauriScanPort implements ScanPort<Scenario> {
  private runs = new Map<string, Run>()
  private loading = new Map<string, Promise<Run>>()
  private id = 0

  /** Diálogo do sistema: a interface nunca recebe caminhos digitados. Pastas o núcleo abre. */
  async pickFiles(kind: 'files' | 'folders' = 'files'): Promise<string[]> {
    const folders = kind === 'folders'
    const chosen = await open({
      multiple: true, directory: folders, title: folders ? 'Escolher pastas para análise' : 'Escolher arquivos para análise',
    })
    if (!chosen) return []
    return Array.isArray(chosen) ? chosen : [chosen]
  }

  /** Análises desta janela mais as do histórico local (F4.3); a desta janela prevalece. */
  async list() {
    const current = Array.from(this.runs.values())
      .filter(run => !isActive(run.data.session))
      .map(run => summarize(run.data.session, run.data))
    const saved = (await invoke<HistoryRow[]>('history_list'))
      .filter(row => !this.runs.has(row.scan_id))
      .map(row => ({
        session: finishedSession(row.scan_id, row.files, row.started_unix_ms, row.duration_ms, row.count, row.errors),
        attention: row.attention, complete: row.complete, count: row.count,
      }))
    return [...current, ...saved].sort((a, b) => b.session.started - a.session.started)
  }

  async start(selection: string[]) {
    const paths = [...new Set(selection)]
    if (!paths.length) throw new Error('Escolha pelo menos um arquivo.')
    if (Array.from(this.runs.values()).some(run => isActive(run.data.session))) {
      throw new Error('Já existe uma análise em andamento.')
    }
    const rest = paths.length > 1 ? ` e mais ${paths.length - 1}` : ''
    const session: Session = {
      // Mesmo formato do núcleo: o relatório volta com este ID, que a tela de resultado confere.
      id: 'scan-' + Date.now() + '-' + ++this.id, selections: paths, title: fileName(paths[0]) + rest,
      started: Date.now(), elapsedMs: 0, state: 'created', phase: 'Preparação', total: null, examined: 0,
    }
    const run: Run = { data: this.packet(session, 0), deltas: [], listeners: new Set() }
    this.runs.set(session.id, run)
    queueMicrotask(() => { void this.execute(run, paths) })
    return session
  }

  async cancel() {
    // AR-02: o núcleo ainda não tem cancelamento; a análise termina sozinha no prazo do worker.
    throw new Error('Cancelar ainda não está disponível no aplicativo desktop.')
  }

  async snapshot(id: string) {
    return (await this.loaded(id)).data
  }

  subscribe(id: string, after: number, receive: Listener) {
    const run = this.runs.get(id)
    // Análise do histórico já terminou: não há o que acompanhar.
    if (!run) return () => {}
    const backlog = run.deltas.filter(item => item.seq > after)
    // Pacotes ao vivo esperam o atraso ser entregue: a ordem de `seq` nunca inverte.
    let queued: Packet[] | undefined = []
    const listener: Listener = packet => { if (queued) queued.push(packet); else receive(packet) }
    run.listeners.add(listener)
    queueMicrotask(() => {
      for (const item of [...backlog, ...(queued ?? [])]) {
        if (!run.listeners.has(listener)) return
        receive(item)
      }
      queued = undefined
    })
    return () => { run.listeners.delete(listener) }
  }

  async result(id: string) {
    const run = await this.loaded(id)
    if (isActive(run.data.session)) throw new Error('A análise ainda está em andamento.')
    if (!run.report) throw new Error(run.data.session.reason ?? 'A análise não produziu relatório.')
    return { report: run.report, reviews: {}, graph: { nodes: run.data.nodes, relations: run.data.relations } }
  }

  private async execute(run: Run, paths: string[]) {
    this.publish(run, { state: 'running', phase: 'Análise estática' }, 'Análise iniciada',
      `${paths.length} arquivo(s) enviados ao núcleo, um por vez, no worker contido.`)
    try {
      const report = adaptReport(await invoke('scan_files', { paths, scanId: run.data.session.id }))
      run.report = report
      const failed = report.subjects.some(s => s.read_status === 'io_error' || s.read_status === 'parser_error')
      const count = report.subjects.length
      const graph = graphFromReport(report)
      this.publish(run, {
        state: failed ? 'completed_with_errors' : 'completed', phase: 'Consolidação', total: count, examined: count,
      }, failed ? 'Análise concluída com erros' : 'Análise concluída', `${count} objeto(s) examinados. O relatório está disponível.`,
      { subjects: report.subjects, evidence: report.evidence, findings: report.findings, ...graph },
      failed ? 'warning' : 'success')
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      this.publish(run, { state: 'failed', reason }, 'Falha na análise', reason, undefined, 'danger')
    }
  }

  private packet(session: Session, seq: number, data?: Partial<Packet>, events: Packet['events'] = []): Packet {
    return {
      version: STREAM_VERSION, scanId: session.id, seq, session, events,
      subjects: data?.subjects ?? [], evidence: data?.evidence ?? [], findings: data?.findings ?? [],
      nodes: data?.nodes ?? [], relations: data?.relations ?? [],
    }
  }

  private publish(run: Run, changes: Partial<Session>, title: string, detail: string, data?: Partial<Packet>,
    tone: Packet['events'][number]['tone'] = 'info') {
    const elapsedMs = Math.max(run.data.session.elapsedMs, Date.now() - run.data.session.started)
    const session = { ...run.data.session, ...changes, elapsedMs }
    const seq = run.data.seq + 1
    const delta = this.packet(session, seq, data, [{ seq, elapsedMs, title, detail, tone }])
    run.data = { ...delta,
      subjects: [...run.data.subjects, ...delta.subjects], evidence: [...run.data.evidence, ...delta.evidence],
      findings: [...run.data.findings, ...delta.findings], nodes: [...run.data.nodes, ...delta.nodes],
      relations: [...run.data.relations, ...delta.relations], events: [...run.data.events, ...delta.events] }
    run.deltas.push(delta)
    for (const receive of Array.from(run.listeners)) receive(delta)
  }

  /** Sessão desta janela ou, se não houver, a análise gravada no histórico local (deduplicada). */
  private async loaded(id: string) {
    const known = this.runs.get(id)
    if (known) return known
    const pending = this.loading.get(id)
    if (pending) return pending
    const task = (async () => {
      const saved = await invoke<unknown>('history_show', { scanId: id })
      if (!saved) throw new Error('Análise não encontrada no histórico.')
      const report = adaptReport(saved)
      const files = report.subjects.filter(s => !s.parent_id).map(s => s.locator)
      const errors = report.subjects.some(s => s.read_status === 'io_error' || s.read_status === 'parser_error')
      const session = finishedSession(report.scan_id, files, report.started_unix_ms, report.duration_ms, report.subjects.length, errors)
      const run: Run = {
        data: this.packet(session, 1, { subjects: report.subjects, evidence: report.evidence, findings: report.findings, ...graphFromReport(report) }),
        deltas: [], listeners: new Set(), report,
      }
      this.runs.set(id, run)
      return run
    })()
    this.loading.set(id, task)
    try {
      return await task
    } finally {
      this.loading.delete(id)
    }
  }
}
