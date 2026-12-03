import { applyPacket, fileName, isActive, STREAM_VERSION, summarize, type Packet, type Session } from '../domain/contracts'
import type { ScanPort } from '../domain/port'
import { examples, fixtureReport, fixtureReviews, fixtureTitle, rowsFor } from './fixtures'

export type Scenario = 'normal' | 'gap' | 'snapshot-error' | 'failure' | 'incompatible' | 'start-error' | 'burst'

const wait = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))
type Rows = ReturnType<typeof rowsFor>
type Listener = (packet: Packet) => void

function packet(session: Session, seq: number, rows: Rows = [], events: Packet['events'] = []): Packet {
  return {
    version: STREAM_VERSION, scanId: session.id, seq, session, events,
    subjects: rows.map(row => row.subject),
    evidence: rows.flatMap(row => row.evidence),
    findings: rows.map(row => row.finding),
    nodes: rows.flatMap(row => row.nodes),
    relations: rows.flatMap(row => row.relations),
  }
}

interface Run {
  data: Packet
  deltas: Packet[]
  rows: Rows
  scenario: Scenario
  listeners: Set<Listener>
  timer?: ReturnType<typeof setTimeout>
  failSnapshot?: boolean
}

function terminalState(rows: Rows): Session['state'] {
  return rows.some(item => item.subject.read_status === 'io_error' || item.subject.read_status === 'parser_error')
    ? 'completed_with_errors'
    : 'completed'
}

export class Simulator implements ScanPort<Scenario> {
  private runs = new Map<string, Run>()
  private active?: string
  private id = 0
  private historyFailure: boolean

  constructor(history: 'seed' | 'empty' | 'error' = 'seed') {
    this.historyFailure = history === 'error'
    if (history === 'empty') return
    const dates = [Date.UTC(2026, 10, 18, 14, 42), Date.UTC(2026, 10, 17, 21, 18), Date.UTC(2026, 10, 16, 15, 6)]
    for (const [index, id] of ['mod', 'installer', 'archive'].entries()) {
      const rows = rowsFor([id])
      const session: Session = {
        id: 'exemplo-' + id, selections: [id], title: fixtureTitle([id]), started: dates[index],
        elapsedMs: 5200 + index * 620, state: terminalState(rows), phase: 'Consolidação', total: rows.length, examined: rows.length,
      }
      this.runs.set(session.id, { data: packet(session, 1, rows), deltas: [], rows, scenario: 'normal', listeners: new Set() })
    }
  }

  async list() {
    await wait(160)
    if (this.historyFailure) {
      this.historyFailure = false
      throw new Error('O histórico simulado está temporariamente indisponível.')
    }
    return Array.from(this.runs.values())
      .filter(run => !isActive(run.data.session))
      .map(run => summarize(run.data.session, run.data))
      .sort((a, b) => b.session.started - a.session.started)
  }

  async start(selection: string[], scenario: Scenario) {
    const selected = [...new Set(selection)]
    if (!selected.length || selected.some(id => !examples.some(item => item.id === id))) {
      throw new Error('Selecione pelo menos um exemplo válido.')
    }
    if (this.active) throw new Error('Já existe uma varredura em andamento.')
    if (scenario === 'start-error') {
      await wait(240)
      throw new Error('Falha simulada ao preparar a sessão. Selecione o cenário Padrão para tentar novamente.')
    }
    const rows = rowsFor(selected, scenario === 'burst')
    const session: Session = {
      id: 'sessao-' + ++this.id, selections: selected,
      title: scenario === 'burst' ? 'Carga de 1.000 arquivos' : fixtureTitle(selected),
      started: Date.now(), elapsedMs: 0, state: 'created', phase: 'Preparação', total: null, examined: 0,
    }
    const run: Run = { data: packet(session, 0), deltas: [], rows, scenario, listeners: new Set() }
    this.runs.set(session.id, run)
    this.active = session.id
    this.schedule(run, 560, () => {
      this.publish(run, { state: 'running', phase: 'Enumeração' }, 'Escopo em enumeração', 'Resolvendo a seleção simulada.')
      this.schedule(run, 780, () => {
        this.publish(run, { phase: 'Análise estática', total: rows.length }, 'Escopo definido', rows.length + ' objetos no escopo.')
        this.advance(run)
      })
    })
    await wait(220)
    return session
  }

  async cancel(id: string) {
    const run = this.requireRun(id)
    if (!isActive(run.data.session)) return
    clearTimeout(run.timer)
    await wait(280)
    if (isActive(run.data.session)) {
      this.publish(run, { state: 'cancelled', reason: 'A varredura foi cancelada a pedido do usuário.' },
        'Varredura cancelada', 'Os objetos examinados permanecem disponíveis.', [], 'warning')
    }
  }

  async snapshot(id: string) {
    const run = this.requireRun(id)
    await wait(380)
    if (run.failSnapshot) {
      run.failSnapshot = false
      throw new Error('Falha simulada ao recuperar o snapshot.')
    }
    return run.data
  }

  subscribe(id: string, after: number, receive: Listener) {
    const run = this.requireRun(id)
    run.listeners.add(receive)
    const backlog = run.deltas.filter(item => item.seq > after)
    queueMicrotask(() => {
      for (const item of backlog) {
        if (!run.listeners.has(receive)) break
        receive(item)
      }
    })
    return () => { run.listeners.delete(receive) }
  }

  async result(id: string) {
    const run = this.requireRun(id)
    await wait(190)
    const { session, examined, nodes, relations } = { ...run.data, examined: run.data.session.examined }
    if (isActive(session)) throw new Error('A varredura ainda está em andamento.')
    const rows = run.rows.slice(0, examined)
    const report = fixtureReport(id, rows, session.started, session.elapsedMs)
    return {
      report: run.scenario === 'incompatible' ? { ...report, schema_version: '1.0.0' } : report,
      reviews: fixtureReviews(rows), graph: { nodes, relations },
    }
  }

  private requireRun(id: string) {
    const run = this.runs.get(id)
    if (!run) throw new Error('Sessão indisponível nesta demonstração.')
    return run
  }

  private schedule(run: Run, ms: number, task: () => void) {
    run.timer = setTimeout(task, ms)
  }

  private advance(run: Run) {
    const burst = run.scenario === 'burst'
    this.schedule(run, burst ? 68 : 640, () => {
      const before = run.data.session.examined
      const rows = run.rows.slice(before, before + (burst ? 10 : Math.ceil(run.rows.length / 5)))
      if (run.scenario === 'failure' && before > 0) {
        this.publish(run, { state: 'failed', reason: 'O analisador simulado foi interrompido.' },
          'Falha no analisador', 'Os objetos já examinados foram preservados.', [], 'danger')
        return
      }
      const examined = before + rows.length
      const tone = rows.some(item => item.finding.assessment === 'threat_identified') ? 'danger' :
        rows.some(item => item.subject.read_status !== 'complete') ? 'warning' : 'info'
      this.publish(run, { examined }, rows.length > 1 ? rows.length + ' objetos examinados' : 'Objeto examinado',
        rows.map(item => fileName(item.subject.locator)).join(' · '), rows, tone)
      if (examined < run.rows.length) {
        this.advance(run)
        return
      }
      this.publish(run, { phase: 'Consolidação' }, 'Consolidando o relatório', 'Organizando a cobertura e as referências de evidência.')
      this.schedule(run, 620, () => {
        const state = terminalState(run.rows)
        this.publish(run, { state }, state === 'completed' ? 'Varredura concluída' : 'Varredura concluída com erros',
          'O relatório está disponível.', [], state === 'completed' ? 'success' : 'warning')
      })
    })
  }

  private publish(run: Run, changes: Partial<Session>, title: string, detail: string, rows: Rows = [], tone: Packet['events'][number]['tone'] = 'info') {
    const elapsedMs = Math.max(run.data.session.elapsedMs, Date.now() - run.data.session.started)
    const session = { ...run.data.session, ...changes, elapsedMs }
    const seq = run.data.seq + 1
    const lastRow = rows.find(item => item.evidence.length) ?? rows[0]
    const delta = packet(session, seq, rows, [{
      seq, elapsedMs, title, detail, tone, subjectId: lastRow?.subject.subject_id, evidenceId: lastRow?.evidence[0]?.evidence_id,
    }])
    run.data = applyPacket(run.data, delta)
    run.deltas.push(delta)
    if (!isActive(session)) this.active = undefined
    if ((run.scenario === 'gap' || run.scenario === 'snapshot-error') && seq === 3) {
      run.failSnapshot = run.scenario === 'snapshot-error'
      return
    }
    for (const receive of Array.from(run.listeners)) receive(delta)
  }
}
