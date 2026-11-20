import { describe, expect, it, vi } from 'vitest'
import cliReport from './fixtures/cli-report.json'

// O comando do núcleo é simulado devolvendo um relatório real da CLI 0.7.0 (paridade de contrato).
// Como o núcleo, devolve o relatório com o ID que a janela enviou.
const graph = { nodes: [{ id: 'subject:s1', subjectId: 's1', kind: 'file', label: 'mod.rar' }], relations: [] }
// Análise retida até o pedido de cancelamento, como o núcleo faz entre arquivos.
const held: { release?: () => void } = {}
let holdNextScan = false
const saved = { ...JSON.parse(JSON.stringify(cliReport)), scan_id: 'scan-9-9', started_unix_ms: 1 }
vi.mock('@tauri-apps/api/core', () => ({
  // Canal real do Tauri: o núcleo manda o andamento por ele durante `scan_files`.
  Channel: class { onmessage: (message: unknown) => void = () => {} },
  invoke: vi.fn(async (cmd: string, args: { scanId: string; onProgress?: { onmessage: (m: unknown) => void } }) => {
    if (cmd === 'scan_options') return { profiles: ['rapido'], tools: [], models: [{ domain: 'pe-dotnet', id: 'booster-1', effect: 'decides' }], models_error: null }
    if (cmd === 'scan_files') args.onProgress?.onmessage({ stage: 'arquivos', done: 0, total: 1, file: 'C:/mods/mod.rar' })
    if (cmd === 'history_list') {
      return [{ scan_id: 'scan-9-9', started_unix_ms: 1, duration_ms: 5, files: ['mod.rar', 'notas.txt'], attention: 0, complete: 0, count: 4, errors: true }]
    }
    if (cmd === 'history_export') return args.scanId === 'scan-9-9' ? saved : null
    if (cmd === 'history_find_hash') return []
    if (cmd === 'history_clear') return 1
    if (cmd === 'scan_cancel') { held.release?.(); return null }
    if (cmd === 'scan_files' && holdNextScan) {
      holdNextScan = false
      await new Promise<void>(resolve => { held.release = resolve })
      throw 'análise cancelada a pedido do usuário'
    }
    if (cmd === 'history_show') return args.scanId === 'scan-9-9' ? { report: saved, graph: { ...graph, version: 1, scan_id: saved.scan_id, snapshot: true, seq: 1, watermark: 1 } } : null
    return { report: { ...JSON.parse(JSON.stringify(cliReport)), scan_id: args.scanId }, graph: { ...graph, version: 1, scan_id: args.scanId, snapshot: true, seq: 1, watermark: 1 } }
  }),
}))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(async () => ['C:/mods/mod.rar']) }))

const { TauriScanPort } = await import('../src/adapters/tauri-scan')
describe('porta do aplicativo desktop', () => {
  it('analisa pela chamada ao núcleo e entrega o relatório sem alterar', async () => {
    const port = new TauriScanPort()
    expect(await port.pickFiles()).toEqual(['C:/mods/mod.rar'])
    await expect(port.start([])).rejects.toThrow('pelo menos um arquivo')
    const session = await port.start(['C:/mods/mod.rar'])
    const packets: number[] = []
    const sessions: { current?: string; models?: string[]; total: number | null }[] = []
    const stop = port.subscribe(session.id, 0, packet => { packets.push(packet.seq); sessions.push(packet.session) })
    await vi.waitFor(async () => expect((await port.snapshot(session.id)).session.state).not.toBe('running'))
    stop()
    const result = await port.result(session.id)
    // A tela de resultado exige que o relatório seja da mesma sessão (o defeito visto no app).
    expect((result.report as { scan_id: string }).scan_id).toBe(session.id)
    expect(result.report).toEqual({ ...cliReport, scan_id: session.id })
    // início (com modelos), andamento do arquivo e fim; o andamento mostra o arquivo atual e o total.
    expect(packets).toEqual([1, 2, 3])
    expect(sessions[0].models).toEqual(['pe-dotnet · booster-1 (decide)'])
    expect(sessions[1]).toMatchObject({ current: 'mod.rar', total: 1 })
    expect(sessions[2].current).toBeUndefined()
    const history = await port.list()
    expect(history.map(h => h.session.id)).toEqual([session.id, 'scan-9-9'])
    expect(history[0].count).toBe(cliReport.subjects.length)
    // Cancelar uma análise já terminada não faz nada (e não incomoda o núcleo).
    await expect(port.cancel(session.id)).resolves.toBeUndefined()
  })

  it('reabre análises do histórico local depois de fechar a janela', async () => {
    const { invoke } = await import('@tauri-apps/api/core')
    const mockInvoke = vi.mocked(invoke)
    mockInvoke.mockClear()
    const port = new TauriScanPort()
    const [entry] = await port.list()
    expect(entry.session).toMatchObject({ id: 'scan-9-9', title: 'mod.rar e mais 1', state: 'completed_with_errors', examined: 4 })
    // ResultPage chama result e snapshot em paralelo: deve consultar history_show só uma vez.
    const [result, snapshot] = await Promise.all([port.result('scan-9-9'), port.snapshot('scan-9-9')])
    const showCalls = mockInvoke.mock.calls.filter(([cmd]) => cmd === 'history_show')
    expect(showCalls).toHaveLength(1)
    expect(snapshot.subjects).toHaveLength(cliReport.subjects.length)
    expect(result.report).toEqual(saved)
    expect(result.graph).toEqual(graph)
    expect(port.subscribe('scan-desconhecida', 0, () => {})).toBeTypeOf('function')
    await expect(port.result('scan-1-0')).rejects.toThrow('não encontrada')
  })
  it('perfil, exportação redigida, busca por hash e limpeza vão ao núcleo', async () => {
    const { invoke } = await import('@tauri-apps/api/core')
    const mockInvoke = vi.mocked(invoke)
    mockInvoke.mockClear()
    const port = new TauriScanPort()
    port.profile = 'inteligente'
    await port.start(['C:/mods/mod.rar'])
    await vi.waitFor(() => expect(mockInvoke.mock.calls.some(([cmd]) => cmd === 'scan_files')).toBe(true))
    expect(mockInvoke.mock.calls.find(([cmd]) => cmd === 'scan_files')?.[1]).toMatchObject({ profile: 'inteligente' })
    await expect(port.redactedReport('scan-9-9')).resolves.toMatchObject({ scan_id: 'scan-9-9' })
    await expect(port.redactedReport('scan-1-0')).rejects.toThrow('não encontrada')
    await expect(port.findHash(' ' + 'a'.repeat(64) + ' ')).resolves.toEqual([])
    expect(mockInvoke.mock.calls.find(([cmd]) => cmd === 'history_find_hash')?.[1]).toEqual({ sha256: 'a'.repeat(64) })
    await vi.waitFor(async () => expect(await port.clearHistory()).toBe(1))
  })
  it('cancelar pede ao núcleo e a sessão termina como cancelada', async () => {
    const port = new TauriScanPort()
    holdNextScan = true
    const session = await port.start(['C:/mods/grande.zip'])
    await vi.waitFor(() => expect(held.release).toBeTypeOf('function'))
    await port.cancel(session.id)
    await vi.waitFor(async () => expect((await port.snapshot(session.id)).session.state).toBe('cancelled'))
    const done = await port.snapshot(session.id)
    expect(done.events.at(-1)?.title).toBe('Análise cancelada')
    await expect(port.result(session.id)).rejects.toThrow('cancelada')
    // cancelar-sem-analise: pedido para sessão que não está rodando não chama o núcleo.
    const { invoke } = await import('@tauri-apps/api/core')
    vi.mocked(invoke).mockClear()
    await port.cancel(session.id)
    expect(vi.mocked(invoke).mock.calls.some(([c]) => c === 'scan_cancel')).toBe(false)
  })
})
