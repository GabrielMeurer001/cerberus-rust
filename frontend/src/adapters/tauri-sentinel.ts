import { invoke } from '@tauri-apps/api/core'
import {
  adaptEndpointSnapshot,
  adaptScanPair,
  type EndpointSnapshot,
  type EventLogChannel,
  type IntegrityReport,
  type NetworkFlow,
  type ProcessRecord,
  type SentinelPort,
} from '../domain/sentinel'
import type { InvestigationCase, OracleCaseView, ProcessKey } from '../domain/sentinel'

/** Adaptador real do Sentinel no shell Tauri (S1/S2, ADR-014, ADR-020). */
export class TauriSentinelPort implements SentinelPort {

  async captureSnapshot(): Promise<EndpointSnapshot> {
    return adaptEndpointSnapshot(await invoke('sentinel_snapshot'))
  }

  async inspectPid(_pid: number, key: ProcessKey): Promise<{ process: ProcessRecord; flows: NetworkFlow[] }> {
    return await invoke<{ process: ProcessRecord; flows: NetworkFlow[] }>('sentinel_inspect_pid', { key })
  }

  async scanPid(_pid: number, key: ProcessKey) {
    return adaptScanPair(await invoke('sentinel_scan_pid', { key }))
  }

  async collectIntegrity(): Promise<IntegrityReport> {
    return await invoke<IntegrityReport>('sentinel_integrity')
  }

  verifyComponent(check: 'sfc' | 'dism') {
    return invoke<import('../domain/sentinel').ComponentCheck>('sentinel_verify', { check })
  }

  baseline(select: boolean) {
    return invoke<Awaited<ReturnType<NonNullable<SentinelPort['baseline']>>>>('sentinel_baseline', { select })
  }

  listSnapshots() { return invoke<string[]>('sentinel_list') }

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
