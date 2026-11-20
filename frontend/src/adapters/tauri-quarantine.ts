import { invoke } from '@tauri-apps/api/core'
import { fileName } from '../domain/contracts'
import type { QuarantineItem, QuarantinePort, QuarantineStatus } from '../domain/quarantine'

/** Registro de `quarantine_list` (núcleo, `domain::quarantine::QuarantineRecord`). */
interface QuarantineRecord {
  item_id: string
  sha256: string
  original_path: string
  size: number
  scan_id: string
  reason: string
  status: QuarantineStatus
  quarantined_at_unix_ms: number
  updated_at_unix_ms: number
}

const finalAction: Record<QuarantineStatus, string> = {
  isolated: 'No cofre',
  restored: 'Restaurado',
  deleted: 'Excluído definitivamente',
}

export function toItem(r: QuarantineRecord): QuarantineItem {
  const trail = [{ timestamp: r.quarantined_at_unix_ms, action: 'Movido para a quarentena', detail: 'SHA-256 conferido antes e depois de mover.' }]
  if (r.status !== 'isolated') {
    trail.push({
      timestamp: r.updated_at_unix_ms,
      action: finalAction[r.status],
      detail: r.status === 'restored' ? `Devolvido a ${r.original_path} com o SHA-256 conferido.` : 'Apagado do cofre a pedido.',
    })
  }
  return {
    id: r.item_id, fileName: fileName(r.original_path), originalPath: r.original_path, sha256: r.sha256,
    sessionTitle: r.scan_id, reason: r.reason, quarantinedAt: r.quarantined_at_unix_ms, status: r.status, trail,
  }
}

/** Quarentena real do desktop: listar, restaurar e excluir passam pelo núcleo Rust. */
export class TauriQuarantinePort implements QuarantinePort {
  async list() {
    return (await invoke<QuarantineRecord[]>('quarantine_list')).map(toItem)
  }

  async restore(id: string) {
    await invoke('quarantine_restore', { itemId: id })
    return this.list()
  }

  async remove(id: string) {
    await invoke('quarantine_delete', { itemId: id })
    return this.list()
  }
}
