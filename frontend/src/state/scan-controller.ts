import { applyPacket, isActive, STREAM_VERSION, type HistoryEntry, type Packet, type Session } from '../domain/contracts'
import type { ScanPort } from '../domain/port'

type Status = 'idle' | 'pending' | 'ready' | 'error'
interface View {
  data?: Packet
  current?: Session
  sync: 'live' | 'syncing' | 'stale'
  renderSource: 'snapshot' | 'delta'
  syncError?: string
  history: HistoryEntry[]
  historyStatus: Status
  historyError?: string
}
const message = (value: unknown) => value instanceof Error ? value.message : 'Erro inesperado.'

export class ScanController<TOptions = void> {
  private view: View = { sync: 'live', renderSource: 'snapshot', history: [], historyStatus: 'idle' }
  private data?: Packet
  private timer?: ReturnType<typeof setTimeout>
  private stop?: () => void
  private listeners = new Set<() => void>()
  private hidden = false
  private starting = false
  private snapshotRequest = 0

  constructor(readonly port: ScanPort<TOptions>) {}

  getView = () => this.view

  subscribe = (listen: () => void) => {
    this.listeners.add(listen)
    return () => { this.listeners.delete(listen) }
  }

  private update(changes: Partial<View>) {
    this.view = { ...this.view, ...changes }
    for (const listener of this.listeners) listener()
  }

  async loadHistory() {
    if (this.view.historyStatus === 'pending') return
    this.update({ historyStatus: 'pending' })
    try {
      this.update({ history: await this.port.list(), historyStatus: 'ready', historyError: undefined })
    } catch (error) {
      this.update({ historyStatus: 'error', historyError: message(error) })
    }
  }

  async start(selection: string[], options: TOptions) {
    if (this.starting || (this.view.current && isActive(this.view.current))) {
      throw new Error('Já existe uma varredura em andamento.')
    }
    this.starting = true
    try {
      const session = await this.port.start(selection, options)
      this.data = undefined
      this.update({ current: session, data: undefined, sync: 'syncing', syncError: undefined })
      void this.resync()
      return session.id
    } finally {
      this.starting = false
    }
  }

  resync = async () => {
    const session = this.view.current
    if (!session) return
    const request = ++this.snapshotRequest
    clearTimeout(this.timer)
    this.timer = undefined
    this.stop?.()
    this.stop = undefined
    this.update({ sync: 'syncing', syncError: undefined })
    try {
      const snapshot = await this.port.snapshot(session.id)
      if (this.view.current?.id !== session.id || request !== this.snapshotRequest) return
      if (snapshot.version !== STREAM_VERSION || snapshot.scanId !== session.id ||
          snapshot.session.id !== session.id || !Number.isSafeInteger(snapshot.seq) ||
          snapshot.seq < (this.data?.seq ?? 0)) {
        throw new Error('O snapshot da sessão é inválido ou incompatível.')
      }
      this.data = snapshot
      this.publish(true, 'snapshot')
      if (isActive(snapshot.session)) this.stop = this.port.subscribe(session.id, snapshot.seq, this.receive)
      else void this.loadHistory()
    } catch (error) {
      if (this.view.current?.id === session.id && request === this.snapshotRequest) {
        this.update({ sync: 'stale', syncError: message(error) })
      }
    }
  }

  private receive = (delta: Packet) => {
    if (!this.data) return
    const previous = this.data
    try {
      this.data = applyPacket(previous, delta)
    } catch {
      void this.resync()
      return
    }
    if (previous === this.data) return
    const next = this.data.session
    if (next.state !== previous.session.state || next.phase !== previous.session.phase) {
      this.publish(true)
    } else if (!this.hidden && !this.timer) {
      this.timer = setTimeout(() => this.publish(), 250)
    }
    if (!isActive(next)) {
      this.stop?.()
      this.stop = undefined
      void this.loadHistory()
    }
  }

  private publish(immediate = false, renderSource: View['renderSource'] = 'delta') {
    clearTimeout(this.timer)
    this.timer = undefined
    if (!this.data || (this.hidden && !immediate)) return
    this.update({ current: this.data.session, data: this.data, sync: 'live', syncError: undefined, renderSource })
  }

  setHidden(hidden: boolean) {
    this.hidden = hidden
    if (!hidden && this.view.sync === 'live') this.publish(false, 'snapshot')
  }
}
