import { describe, expect, it, vi } from 'vitest'
import cliReport from './fixtures/cli-report.json'

// O comando do núcleo é simulado devolvendo um relatório real da CLI 0.7.0 (paridade de contrato).
// Como o núcleo, devolve o relatório com o ID que a janela enviou.
const saved = { ...JSON.parse(JSON.stringify(cliReport)), scan_id: 'scan-9-9', started_unix_ms: 1 }
vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(async (cmd: string, args: { scanId: string }) => {
    if (cmd === 'history_list') {
      return [{ scan_id: 'scan-9-9', started_unix_ms: 1, duration_ms: 5, files: ['mod.rar', 'notas.txt'], attention: 0, complete: 0, count: 4, errors: true }]
    }
    if (cmd === 'history_show') return args.scanId === 'scan-9-9' ? saved : null
    return { ...JSON.parse(JSON.stringify(cliReport)), scan_id: args.scanId }
  }),
}))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(async () => ['C:/mods/mod.rar']) }))

const { graphFromReport, TauriScanPort } = await import('../src/adapters/tauri-scan')
const { adaptReport } = await import('../src/domain/contracts')

describe('porta do aplicativo desktop', () => {
  it('monta o grafo só com o que o relatório traz', () => {
    const report = adaptReport(cliReport)
    const graph = graphFromReport(report)
    expect(graph.nodes).toHaveLength(report.subjects.length + report.evidence.length + report.findings.length)
    const contains = graph.relations.filter(r => r.label === 'contém')
    expect(contains).toHaveLength(report.subjects.filter(s => s.parent_id).length)
    const ids = new Set(graph.nodes.map(n => n.id))
    expect(graph.relations.every(r => ids.has(r.from) && ids.has(r.to))).toBe(true)
  })

  it('analisa pela chamada ao núcleo e entrega o relatório sem alterar', async () => {
    const port = new TauriScanPort()
    expect(await port.pickFiles()).toEqual(['C:/mods/mod.rar'])
    await expect(port.start([])).rejects.toThrow('pelo menos um arquivo')
    const session = await port.start(['C:/mods/mod.rar'])
    const packets: number[] = []
    const stop = port.subscribe(session.id, 0, packet => packets.push(packet.seq))
    await vi.waitFor(async () => expect((await port.snapshot(session.id)).session.state).not.toBe('running'))
    stop()
    const result = await port.result(session.id)
    // A tela de resultado exige que o relatório seja da mesma sessão (o defeito visto no app).
    expect((result.report as { scan_id: string }).scan_id).toBe(session.id)
    expect(result.report).toEqual({ ...cliReport, scan_id: session.id })
    expect(packets).toEqual([1, 2])
    const history = await port.list()
    expect(history.map(h => h.session.id)).toEqual([session.id, 'scan-9-9'])
    expect(history[0].count).toBe(cliReport.subjects.length)
    await expect(port.cancel()).rejects.toThrow('Cancelar')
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
    expect(port.subscribe('scan-desconhecida', 0, () => {})).toBeTypeOf('function')
    await expect(port.result('scan-1-0')).rejects.toThrow('não encontrada')
  })
})
