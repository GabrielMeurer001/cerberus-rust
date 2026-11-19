import { describe, expect, it } from 'vitest'
import { SentinelSimulator } from '../src/adapters/sentinel-simulator'
import {
  adaptEndpointSnapshot,
  buildProcessHierarchy,
  filterProcesses,
  SENTINEL_VERSION,
  type ProcessRecord,
} from '../src/domain/sentinel'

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
})
