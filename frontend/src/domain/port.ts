import type { HistoryEntry, Packet, ScanResult, Session } from './contracts'

export interface ScanPort<TOptions = void> {
  list(): Promise<HistoryEntry[]>
  start(selection: string[], options: TOptions): Promise<Session>
  cancel(id: string): Promise<void>
  snapshot(id: string): Promise<Packet>
  subscribe(id: string, after: number, receive: (packet: Packet) => void): () => void
  result(id: string): Promise<ScanResult>
}
