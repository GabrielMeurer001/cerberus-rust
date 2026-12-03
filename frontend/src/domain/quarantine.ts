export type QuarantineStatus = 'isolated' | 'restored' | 'deleted'

export interface QuarantineEvent {
  timestamp: number
  action: string
  detail: string
}

export interface QuarantineItem {
  id: string
  fileName: string
  originalPath: string
  sha256: string
  sessionTitle: string
  reason: string
  quarantinedAt: number
  status: QuarantineStatus
  trail: QuarantineEvent[]
}

/** Quarentena real do desktop (ADR-022): o núcleo move, confere o SHA-256 e registra. */
export interface QuarantinePort {
  list(): Promise<QuarantineItem[]>
  restore(id: string): Promise<QuarantineItem[]>
  remove(id: string): Promise<QuarantineItem[]>
}
