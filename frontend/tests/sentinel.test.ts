import { describe, expect, it, vi } from 'vitest'
import { SentinelSimulator } from '../src/adapters/sentinel-simulator'
import {
  adaptEndpointSnapshot,
  buildProcessHierarchy,
  filterProcesses,
  reviewItems,
  SENTINEL_VERSION,
  type ProcessRecord,
} from '../src/domain/sentinel'

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(async (cmd: string, args?: Record<string, unknown>) => {
    const sim = new SentinelSimulator()
    if (cmd === 'sentinel_capture' || cmd === 'sentinel_load') return await sim.capture()
    if (cmd === 'sentinel_delete') return true
    if (cmd === 'sentinel_clear') return 1
    if (cmd === 'sentinel_case') {
      const bundle = await sim.loadCase()
      return {
        caseData: { ...bundle.caseData, case_id: String(args?.snapshotId ?? '') },
        oracleView: { ...bundle.oracleView, case_id: String(args?.snapshotId ?? '') },
      }
    }
    if (cmd === 'sentinel_inspect_pid') return await sim.inspectPid((args?.key as { pid: number }).pid)
    if (cmd === 'sentinel_integrity') return await sim.collectIntegrity()
    if (cmd === 'sentinel_eventlog') return await sim.loadCase()
    if (cmd === 'sentinel_list') return [{ snapshot_id: 'snap-sim-01', observed_at_unix_ms: 1 }]
    return null
  }),
}))

const { TauriSentinelPort } = await import('../src/adapters/tauri-sentinel')

describe('domínio e simulador do Sentinel', () => {
  it('valida versão do snapshot e recusa major incompatível', async () => {
    const sim = new SentinelSimulator()
    const snap = await sim.captureSnapshot()
    expect(adaptEndpointSnapshot(snap).snapshot_id).toBe('snap-sim-01')

    expect(() => adaptEndpointSnapshot({ ...snap, schema_version: '2.0.0' })).toThrow('incompatível')
    expect(() => adaptEndpointSnapshot({ schema_version: SENTINEL_VERSION })).toThrow('incompleto')
  })

  it('calcula profundidade da árvore pai/filho e ignora falso pai com PID reutilizado', () => {
    const procs: ProcessRecord[] = [
      {
        key: { host_id: 'H', boot_id: 1, pid: 100, created_at_unix_ms: 1000 },
        parent_pid: null,
        name: 'explorer.exe',
        access: 'complete',
      },
      {
        key: { host_id: 'H', boot_id: 1, pid: 200, created_at_unix_ms: 2000 },
        parent_pid: 100,
        parent_key: { host_id: 'H', boot_id: 1, pid: 100, created_at_unix_ms: 1000 },
        name: 'launcher.exe',
        access: 'complete',
      },
      {
        key: { host_id: 'H', boot_id: 1, pid: 300, created_at_unix_ms: 5000 },
        parent_pid: null,
        name: 'reutilizou_pid_300.exe',
        access: 'complete',
      },
      {
        key: { host_id: 'H', boot_id: 1, pid: 400, created_at_unix_ms: 3000 },
        parent_pid: 300,
        parent_key: { host_id: 'H', boot_id: 1, pid: 300, created_at_unix_ms: 5000 },
        name: 'filho_anterior.exe',
        access: 'complete',
      },
    ]

    const tree = buildProcessHierarchy(procs)
    expect(tree.map(t => [t.record.name, t.depth])).toEqual([
      ['explorer.exe', 0],
      ['launcher.exe', 1],
      ['reutilizou_pid_300.exe', 0],
      ['filho_anterior.exe', 0],
    ])
  })

  it('filtra processos por texto e cobertura e encaminha PID ao Binary Inspector', async () => {
    const sim = new SentinelSimulator()
    const snap = await sim.captureSnapshot()

    expect(filterProcesses(snap.processes, 'orbit', 'all')).toHaveLength(2)
    expect(filterProcesses(snap.processes, '', 'restricted').map(p => p.name)).toEqual([
      'System',
      'SecurityHealthService.exe',
    ])

    const { process, report } = await sim.scanPid(4680)
    expect(process.artifact?.scanner_result_id).toBe(report.scan_id)
    expect(report.subjects[0].gaps).toContain(
      'arquivo em disco foi modificado após o horário de criação do processo em execução',
    )
  })

  it('visão geral reúne fatos observados para revisão sem pontuar nem confundir PID reutilizado', async () => {
    const sim = new SentinelSimulator()
    const snap = await sim.captureSnapshot()
    const integrity = await sim.collectIntegrity()

    const cases = [
      {
        name: 'snapshot e integridade do simulador',
        snap,
        expected: [
          ['orbit-launcher.exe', 'explorer.exe', ['signature', 'flow', 'flow']],
          ['aurora-updater.exe', 'orbit-launcher.exe', ['disk_modified', 'signature', 'flow']],
          ['OrbitHelper.lnk', undefined, ['signature', 'startup']],
          ['OrbitUpdater', undefined, ['signature', 'startup']],
          ['AuroraSync', undefined, ['signature', 'task']],
          ['OrbitFilterDrv', undefined, ['signature', 'driver']],
          ['config.ini', undefined, ['baseline']],
        ],
      },
      {
        name: 'pai com PID reutilizado não é nomeado',
        snap: {
          ...snap,
          processes: snap.processes.map(p => p.key.pid === 4120 ? { ...p, key: { ...p.key, created_at_unix_ms: 1 } } : p),
        },
        expected: [
          ['orbit-launcher.exe', 'explorer.exe', ['signature', 'flow', 'flow']],
          ['aurora-updater.exe', undefined, ['disk_modified', 'signature', 'flow']],
          ['OrbitHelper.lnk', undefined, ['signature', 'startup']],
          ['OrbitUpdater', undefined, ['signature', 'startup']],
          ['AuroraSync', undefined, ['signature', 'task']],
          ['OrbitFilterDrv', undefined, ['signature', 'driver']],
          ['config.ini', undefined, ['baseline']],
        ],
      },
    ]

    for (const c of cases) {
      const items = reviewItems(c.snap, integrity)
      expect(items.map(i => [i.subject, i.parentName, i.facts.map(f => f.kind)]), c.name).toEqual(c.expected)
    }
    expect(reviewItems({ ...snap, flows: [], drivers: [] }).every(i => i.pid !== undefined)).toBe(true)
  })

  it('adaptador Tauri abre o caso pelo ID da captura salva, consulta Event Log e revalida ProcessKey', async () => {
    const { invoke } = await import('@tauri-apps/api/core')
    const port = new TauriSentinelPort()
    const { snapshot: snap, integrity } = await port.capture()
    expect(integrity?.firewall_domain).toBeDefined()
    const bundle = await port.loadCase(snap.snapshot_id)
    expect(bundle.caseData.case_id).toBe('snap-sim-01')
    expect(await port.listSnapshots()).toEqual([{ snapshot_id: 'snap-sim-01', observed_at_unix_ms: 1 }])
    // A captura salva volta inteira (snapshot e postura) e pode ser apagada sozinha ou com o histórico todo.
    expect((await port.openCapture('snap-sim-01')).snapshot.snapshot_id).toBe('snap-sim-01')
    expect(invoke).toHaveBeenCalledWith('sentinel_load', { snapshotId: 'snap-sim-01' })
    expect(await port.deleteCapture('snap-sim-01')).toBe(true)
    expect(invoke).toHaveBeenCalledWith('sentinel_delete', { snapshotId: 'snap-sim-01' })
    expect(await port.clearCaptures()).toBe(1)
    const key = snap.processes[1].key
    await port.inspectPid(key.pid, key)
    expect(invoke).toHaveBeenCalledWith('sentinel_inspect_pid', { key })
    await port.queryEventLog('System')
    expect(invoke).toHaveBeenCalledWith('sentinel_eventlog', { channel: 'System', limit: 100 })
  })

  it('filtro "Para revisar" mostra só os processos com sinal, inclusive somado à busca', async () => {
    const snap = await new SentinelSimulator().captureSnapshot()
    const review = new Set(reviewItems(snap).flatMap(i => i.pid === undefined ? [] : [i.pid]))
    expect(review.size).toBeGreaterThan(0)
    const shown = filterProcesses(snap.processes, '', 'review', review)
    expect(shown.map(p => p.key.pid).sort()).toEqual([...review].sort())
    expect(filterProcesses(snap.processes, 'nada-com-esse-nome', 'review', review)).toEqual([])
    expect(filterProcesses(snap.processes, '', 'review')).toEqual([])
  })
})
