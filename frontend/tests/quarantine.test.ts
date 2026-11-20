import { describe, expect, it, vi } from 'vitest'

// O núcleo é simulado no limite do IPC: a porta só traduz o registro e chama os comandos certos.
const record = (status: string) => ({
  item_id: 'q-1-aaaaaaaaaaaa', sha256: 'a'.repeat(64), original_path: String.raw`C:\Jogos\mods\ruim.dll`, size: 10,
  scan_id: 'scan-1-1', reason: 'hash em lista de maliciosos', status,
  quarantined_at_unix_ms: 1000, updated_at_unix_ms: 2000,
})
let state = 'isolated'
vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(async (cmd: string) => {
    if (cmd === 'quarantine_restore') state = 'restored'
    if (cmd === 'quarantine_delete') state = 'deleted'
    return cmd === 'quarantine_list' ? [record(state)] : record(state)
  }),
}))

const { TauriQuarantinePort } = await import('../src/adapters/tauri-quarantine')

describe('quarentena real do desktop', () => {
  it('lista, restaura e exclui pelo núcleo, com a trilha montada do registro', async () => {
    const { invoke } = await import('@tauri-apps/api/core')
    const port = new TauriQuarantinePort()
    const [item] = await port.list()
    expect(item).toMatchObject({ id: 'q-1-aaaaaaaaaaaa', fileName: 'ruim.dll', status: 'isolated', sessionTitle: 'scan-1-1' })
    expect(item.trail).toHaveLength(1)
    const [restored] = await port.restore(item.id)
    expect(restored.status).toBe('restored')
    expect(restored.trail.at(-1)?.action).toBe('Restaurado')
    expect(vi.mocked(invoke)).toHaveBeenCalledWith('quarantine_restore', { itemId: item.id })
    state = 'isolated'
    const [deleted] = await port.remove(item.id)
    expect(deleted.status).toBe('deleted')
    expect(vi.mocked(invoke)).toHaveBeenCalledWith('quarantine_delete', { itemId: item.id })
  })
})
