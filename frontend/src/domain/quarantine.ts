export type QuarantineStatus = 'isolated' | 'restored'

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
  conflictAtDestination?: string
  trail: QuarantineEvent[]
}

export interface QuarantinePort {
  list(): QuarantineItem[]
  restore(id: string): QuarantineItem[]
  reisolate(id: string): QuarantineItem[]
}
