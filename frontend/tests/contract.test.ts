import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fixtureReport, rowsFor } from '../src/adapters/fixtures'
import { Simulator, type Scenario } from '../src/adapters/simulator'
import { adaptReport, applyPacket, isActive, type Packet } from '../src/domain/contracts'
import { ScanController } from '../src/state/scan-controller'
import cliReport from './fixtures/cli-report.json'

describe('relatório', () => {
  it('preserva o relatório real da CLI e aceita o esquema anterior', () => {
    expect(adaptReport(JSON.parse(JSON.stringify(cliReport)))).toEqual(cliReport)
    expect(adaptReport({ ...cliReport, schema_version: '0.2.0' }).subjects[0]).toEqual(cliReport.subjects[0])
  })

  it('rejeita major incompatível, categoria herdada e contador fora da precisão', () => {
    expect(() => adaptReport({ ...cliReport, schema_version: '1.0.0' })).toThrow('incompatível')
    expect(() => adaptReport({ ...cliReport, findings: [{ ...cliReport.findings[0], assessment: 'toString' }] })).toThrow('inválidos')
    expect(() => adaptReport({ ...cliReport, duration_ms: Number.MAX_SAFE_INTEGER + 1 })).toThrow('inválidos')
    // 7z e RAR vêm do esquema 0.7.0 (ADR-013); formato fora do contrato continua recusado.
    const withFormat = (format: string) => ({ ...cliReport, subjects: [{ ...cliReport.subjects[0], format }] })
    expect(adaptReport(withFormat('seven_zip')).subjects[0].format).toBe('seven_zip')
    expect(() => adaptReport(withFormat('tar'))).toThrow('inválidos')
  })

  it('aceita estrutura PE e etapas do esquema 0.9.0 e recusa valores fora do contrato', () => {
    const pe = {
      parser: 'goblin 0.10', machine: 0x8664, is_64: true, is_dll: false, entry_point_rva: 4096,
      has_certificate_table: false, imports: [{ dll: 'KERNEL32.dll', functions: ['ExitProcess'] }],
      sections: [{ name: '.text', virtual_size: 10, raw_size: 512, raw_offset: 1024, characteristics: 0x60000020, entropy_milli: 6238 }],
      exports: ['Inicia'], exports_total: 3, overlay: { offset: 1536, size: 16, only_certificate: false },
      is_dotnet: true, has_rich_header: true, resource_types: 7, anomalies: ['overlay_present'],
    }
    const stages = [{ stage: 'ml', status: 'not_applicable', detail: 'PE de 32 bits' }, { stage: 'signature', status: 'completed' }]
    const withSubject = (extra: object) =>
      ({ ...cliReport, schema_version: '0.9.0', subjects: [{ ...cliReport.subjects[0], ...extra }] })
    expect(adaptReport(withSubject({ pe, stages })).subjects[0]).toMatchObject({ pe, stages })
    expect(() => adaptReport(withSubject({ pe: { ...pe, anomalies: ['virus'] } }))).toThrow('inválidos')
    expect(() => adaptReport(withSubject({ pe: { ...pe, sections: [{ name: '.text' }] } }))).toThrow('inválidos')
    expect(() => adaptReport(withSubject({ stages: [{ stage: 'ml', status: 'clean' }] }))).toThrow('inválidos')
  })

  it('preserva as quatro avaliações e a cobertura parcial de um achado forte', () => {
    const report = adaptReport(fixtureReport('teste', rowsFor(['mod', 'installer', 'archive']), 0, 0))
    expect(new Set(report.findings.map(item => item.assessment))).toEqual(new Set([
      'threat_identified', 'suspicious', 'inconclusive', 'no_evidence_detected',
    ]))
    const strong = report.findings.find(item => item.assessment === 'threat_identified')!
    const subject = report.subjects.find(item => item.subject_id === strong.subject_id)!
    expect(subject.read_status).toBe('partial')
    expect(subject.gaps).not.toHaveLength(0)
    expect(report.evidence.find(item => item.evidence_id === strong.evidence_refs[0])?.origin_version).toBe('1.2.0')
  })
})

describe('sessão e replay', () => {
  beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(1000) })
  afterEach(() => vi.useRealTimers())

  async function open(controller: ScanController<Scenario>, scenario: Scenario) {
    const pending = controller.start(['mod', 'installer'], scenario)
    await vi.advanceTimersByTimeAsync(650)
    return pending
  }

  it('ignora duplicatas, rejeita um delta fora de ordem e aplica a sequência contígua', async () => {
    const port = new Simulator('empty')
    const controller = new ScanController(port)
    const id = await open(controller, 'normal')
    const stream: Packet[] = []
    const stop = port.subscribe(id, 0, item => stream.push(item))
    const base = controller.getView().data!
    await vi.advanceTimersByTimeAsync(2300)
    expect(stream.length).toBeGreaterThan(3)
    const next = stream.findIndex(item => item.seq === base.seq + 1)
    expect(() => applyPacket(base, stream[next + 1])).toThrow('Lacuna')
    const first = applyPacket(base, stream[next])
    expect(applyPacket(first, stream[next])).toBe(first)
    const projected = stream.slice(next).reduce(applyPacket, base)
    expect(projected.subjects).toEqual(controller.getView().data?.subjects)
    stop()
  })

  it('recupera a lacuna com snapshot e alcança a projeção canônica', async () => {
    const port = new Simulator('empty')
    const controller = new ScanController(port)
    const syncStates = new Set<string>()
    controller.subscribe(() => syncStates.add(controller.getView().sync))
    const id = await open(controller, 'gap')
    await vi.advanceTimersByTimeAsync(7000)
    const pending = port.snapshot(id)
    await vi.advanceTimersByTimeAsync(400)
    expect(syncStates).toEqual(new Set(['syncing', 'live']))
    expect(controller.getView().data).toEqual(await pending)
    expect(controller.getView().history[0].session.state).toBe('completed_with_errors')
  })

  it('mantém o último snapshot se a recuperação falhar e permite tentar novamente', async () => {
    const port = new Simulator('empty')
    const controller = new ScanController(port)
    const id = await open(controller, 'snapshot-error')
    await vi.advanceTimersByTimeAsync(2600)
    expect(controller.getView().sync).toBe('stale')
    const stale = controller.getView().data!
    await vi.advanceTimersByTimeAsync(500)
    expect(controller.getView().data).toBe(stale)
    const retry = controller.resync()
    await vi.advanceTimersByTimeAsync(5000)
    await retry
    expect(controller.getView().sync).toBe('live')
    const pending = port.snapshot(id)
    await vi.advanceTimersByTimeAsync(400)
    expect(controller.getView().data).toEqual(await pending)
  })

  it('bloqueia uma segunda sessão ativa e preserva o relatório parcial no cancelamento', async () => {
    const port = new Simulator('empty')
    const controller = new ScanController(port)
    const id = await open(controller, 'normal')
    await expect(controller.start(['mod'], 'normal')).rejects.toThrow('andamento')
    await vi.advanceTimersByTimeAsync(1450)
    const mightCancel = port.cancel(id)
    await vi.advanceTimersByTimeAsync(300)
    await mightCancel
    expect(controller.getView().current?.state).toBe('cancelled')
    expect(isActive(controller.getView().current!)).toBe(false)
    const report = port.result(id)
    await vi.advanceTimersByTimeAsync(200)
    expect(adaptReport((await report).report).subjects).toHaveLength(2)
  })
})
