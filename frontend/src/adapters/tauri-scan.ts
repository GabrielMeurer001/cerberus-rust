import { Channel, invoke } from '@tauri-apps/api/core'
import { open } from '@tauri-apps/plugin-dialog'
import {
  adaptReport, fileName, isActive, profileLabels, STREAM_VERSION, summarize,
  type Assessment, type Packet, type Profile, type ScanReport, type Session,
} from '../domain/contracts'
import type { ScanPort } from '../domain/port'
import type { Scenario } from './simulator'

/** Verdadeiro dentro do shell Tauri (F4, ADR-014); no navegador fica o simulador. */
export const isDesktop = () => typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window

type Listener = (packet: Packet) => void

interface DesktopAnalysis {
  report: unknown
  quarantined?: { path: string; item_id: string | null; error: string | null }[]
  graph: Pick<Packet, 'nodes' | 'relations'> & { version: number; scan_id: string; snapshot: boolean; seq: number; watermark: number }
}

function snapshotGraph(analysis: DesktopAnalysis, scanId: string) {
  const g = analysis.graph
  if (!g || g.scan_id !== scanId || g.version !== 1 || !g.snapshot || g.seq !== g.watermark ||
      !Number.isSafeInteger(g.seq) || g.seq < 1 || !Array.isArray(g.nodes) || !Array.isArray(g.relations)) {
    throw new Error('Snapshot de grafo incompatível com a análise.')
  }
  return { nodes: g.nodes, relations: g.relations }
}

/** Andamento enviado pelo núcleo durante `scan_files`. */
interface ScanProgress {
  stage: 'arquivos' | 'modelos' | 'ferramentas' | 'politica'
  done: number
  total: number
  file: string | null
}

const stageLabels: Record<ScanProgress['stage'], string> = {
  arquivos: 'Lendo arquivos no worker contido',
  modelos: 'Aplicando listas de hash e modelos instalados',
  ferramentas: 'Rodando ferramentas externas do perfil',
  politica: 'Política decidindo cada objeto',
}

/** `scan_options`: perfis, ferramentas e modelos instalados, lidos pelo núcleo. */
export interface ScanOptions {
  profiles: Profile[]
  tools: { id: string; name: string; version: string; state: 'ready' | 'missing' | 'hash_mismatch' }[]
  models: { domain: string; id: string; effect: 'shadow' | 'decides' }[]
  models_error: string | null
}

/** Ocorrência de um SHA-256 no histórico local (`history_find_hash`). */
export interface Sighting {
  scan_id: string
  started_unix_ms: number
  subject_id: string
  locator: string
  assessment: Assessment | null
  policy_version: string | null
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
  /** Perfil das próximas análises; o núcleo valida e o grava no relatório (0.11.0). */
  profile: Profile = 'rapido'
  /** Quarentena automática de "ameaça identificada" ao fim da análise (ADR-022). Desligada por padrão. */
  autoQuarantine = false

  options() {
    return invoke<ScanOptions>('scan_options')
  }

  /** O núcleo valida o hash (64 hexadecimais) e devolve só fatos gravados. */
  findHash(sha256: string) {
    return invoke<Sighting[]>('history_find_hash', { sha256: sha256.trim() })
  }

  /** Relatório gravado com perfil, usuário e máquina redigidos no núcleo, para exportar (SEC-02). */
  async redactedReport(id: string) {
    const report = await invoke<unknown>('history_export', { scanId: id })
    if (!report) throw new Error('Análise não encontrada no histórico.')
    return adaptReport(report)
  }

  /** Documentos studio-v1 lidos pelo núcleo dos modelos instalados e do manifesto de ferramentas. */
  studioCatalog() {
    return invoke<{ documents: unknown[]; errors: string[] }>('studio_catalog')
  }

  /** Apaga o histórico local inteiro. Quem chama confirma com o usuário antes. */
  async clearHistory() {
    if (Array.from(this.runs.values()).some(run => isActive(run.data.session))) {
      throw new Error('Espere a análise em andamento terminar.')
    }
    const removed = await invoke<number>('history_clear')
    this.runs.clear()
    return removed
  }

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

  /** AR-02: o núcleo para antes do próximo arquivo; a análise cancelada não vai ao histórico. */
  async cancel(id: string) {
    const run = this.runs.get(id)
    if (!run || !isActive(run.data.session)) return
    await invoke('scan_cancel')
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
    // Modelos: os mesmos que o núcleo carrega para esta análise; falha de leitura não impede a análise.
    const options = await this.options().catch(() => undefined)
    const models = options?.models.map(m => `${m.domain} · ${m.id} (${m.effect === 'decides' ? 'decide' : 'shadow'})`) ?? []
    this.publish(run, { state: 'running', phase: 'Análise estática', profile: this.profile, models }, 'Análise iniciada',
      `Perfil ${profileLabels[this.profile]}. ${models.length ? `Modelos: ${models.join(', ')}.` : 'Sem modelos instalados.'} ` +
      'Pastas viram a lista de arquivos dentro delas; cada arquivo é lido no worker contido.')
    const onProgress = new Channel<ScanProgress>()
    onProgress.onmessage = progress => {
      if (!isActive(run.data.session)) return
      this.publish(run, {
        total: progress.total, examined: progress.done, step: stageLabels[progress.stage],
        current: progress.file ? fileName(progress.file) : undefined,
        phase: progress.stage === 'politica' ? 'Consolidação' : 'Análise estática',
      })
    }
    try {
      const analysis = await invoke<DesktopAnalysis>('scan_files', { paths, scanId: run.data.session.id, profile: this.profile, autoQuarantine: this.autoQuarantine, onProgress })
      const report = adaptReport(analysis.report)
      run.report = report
      const failed = report.subjects.some(s => s.read_status === 'io_error' || s.read_status === 'parser_error')
      const count = report.subjects.length
      const graph = snapshotGraph(analysis, report.scan_id)
      this.publish(run, {
        state: failed ? 'completed_with_errors' : 'completed', phase: 'Consolidação', total: count, examined: count,
        current: undefined, step: undefined,
      }, failed ? 'Análise concluída com erros' : 'Análise concluída', `${count} objeto(s) examinados. O relatório está disponível.`,
      { subjects: report.subjects, evidence: report.evidence, findings: report.findings, ...graph },
      failed ? 'warning' : 'success')
      const moved = (analysis.quarantined ?? []).filter(q => q.item_id)
      const notMoved = (analysis.quarantined ?? []).filter(q => !q.item_id)
      if (moved.length || notMoved.length) {
        const detail = [
          moved.length ? `${moved.length} movido(s) para a quarentena: ${moved.map(q => fileName(q.path)).join(', ')}.` : '',
          notMoved.length ? `Não movido(s): ${notMoved.map(q => `${fileName(q.path)} (${q.error})`).join('; ')}.` : '',
        ].filter(Boolean).join(' ')
        this.publish(run, {}, 'Quarentena automática', detail, undefined, notMoved.length ? 'danger' : 'warning')
      }
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      if (reason.includes('cancelada')) {
        this.publish(run, { state: 'cancelled', reason: 'A análise foi cancelada a pedido do usuário.' },
          'Análise cancelada', 'Nada desta análise foi gravado no histórico.', undefined, 'warning')
      } else {
        this.publish(run, { state: 'failed', reason }, 'Falha na análise', reason, undefined, 'danger')
      }
    }
  }

  private packet(session: Session, seq: number, data?: Partial<Packet>, events: Packet['events'] = []): Packet {
    return {
      version: STREAM_VERSION, scanId: session.id, seq, session, events,
      subjects: data?.subjects ?? [], evidence: data?.evidence ?? [], findings: data?.findings ?? [],
      nodes: data?.nodes ?? [], relations: data?.relations ?? [],
    }
  }

  /** Sem `title`, o pacote só atualiza a sessão (andamento) e não entra no log de eventos. */
  private publish(run: Run, changes: Partial<Session>, title?: string, detail = '', data?: Partial<Packet>,
    tone: Packet['events'][number]['tone'] = 'info') {
    const elapsedMs = Math.max(run.data.session.elapsedMs, Date.now() - run.data.session.started)
    const session = { ...run.data.session, ...changes, elapsedMs }
    const seq = run.data.seq + 1
    const delta = this.packet(session, seq, data, title ? [{ seq, elapsedMs, title, detail, tone }] : [])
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
      const saved = await invoke<DesktopAnalysis | null>('history_show', { scanId: id })
      if (!saved) throw new Error('Análise não encontrada no histórico.')
      const report = adaptReport(saved.report)
      const files = report.subjects.filter(s => !s.parent_id).map(s => s.locator)
      const errors = report.subjects.some(s => s.read_status === 'io_error' || s.read_status === 'parser_error')
      const session = finishedSession(report.scan_id, files, report.started_unix_ms, report.duration_ms, report.subjects.length, errors)
      const run: Run = {
        data: this.packet(session, 1, { subjects: report.subjects, evidence: report.evidence, findings: report.findings, ...snapshotGraph(saved, report.scan_id) }),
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
