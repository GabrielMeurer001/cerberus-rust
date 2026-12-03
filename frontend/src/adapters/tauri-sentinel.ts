import { invoke } from '@tauri-apps/api/core'
import {
  adaptEndpointSnapshot,
  adaptScanPair,
  type Capture,
  type EventLogChannel,
  type IntegrityReport,
  type NetworkFlow,
  type ProcessRecord,
  type SavedCapture,
  type SentinelPort,
} from '../domain/sentinel'
import type { InvestigationCase, OracleCaseView, ProcessKey } from '../domain/sentinel'

/** Adaptador real do Sentinel no shell Tauri (S1/S2, ADR-014, ADR-020). */
export class TauriSentinelPort implements SentinelPort {

  async capture(): Promise<Capture> {
    const { snapshot, integrity } = await invoke<{ snapshot: unknown; integrity: IntegrityReport | null }>('sentinel_capture')
    return { snapshot: adaptEndpointSnapshot(snapshot), integrity }
  }

  async openCapture(snapshotId: string): Promise<Capture> {
    const { snapshot, integrity } = await invoke<{ snapshot: unknown; integrity: IntegrityReport | null }>('sentinel_load', { snapshotId })
    return { snapshot: adaptEndpointSnapshot(snapshot), integrity }
  }

  deleteCapture(snapshotId: string) { return invoke<boolean>('sentinel_delete', { snapshotId }) }

  clearCaptures() { return invoke<number>('sentinel_clear') }

  async inspectPid(_pid: number, key: ProcessKey): Promise<{ process: ProcessRecord; flows: NetworkFlow[] }> {
    return await invoke<{ process: ProcessRecord; flows: NetworkFlow[] }>('sentinel_inspect_pid', { key })
  }

  async scanPid(_pid: number, key: ProcessKey) {
    return adaptScanPair(await invoke('sentinel_scan_pid', { key }))
  }

  verifyComponent(check: 'sfc' | 'dism') {
    return invoke<import('../domain/sentinel').ComponentCheck>('sentinel_verify', { check })
  }

  baseline(select: boolean) {
    return invoke<Awaited<ReturnType<NonNullable<SentinelPort['baseline']>>>>('sentinel_baseline', { select })
  }

  listSnapshots() { return invoke<SavedCapture[]>('sentinel_list') }

  replay() {
    return invoke<{ caseData: InvestigationCase; oracleView: OracleCaseView } | null>('sentinel_replay')
  }

  queryEventLog(channel: EventLogChannel) {
    return invoke<{ caseData: InvestigationCase; oracleView: OracleCaseView }>('sentinel_eventlog', { channel, limit: 100 })
  }

  async loadCase(snapshotId: string) {
    return invoke<{ caseData: InvestigationCase; oracleView: OracleCaseView }>('sentinel_case', { snapshotId })
  }
}
