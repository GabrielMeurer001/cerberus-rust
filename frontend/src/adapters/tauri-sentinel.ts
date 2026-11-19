import { invoke } from '@tauri-apps/api/core'
import {
  adaptEndpointSnapshot,
  adaptScanPair,
  type EndpointSnapshot,
  type IntegrityReport,
  type NetworkFlow,
  type ProcessRecord,
  type SentinelPort,
} from '../domain/sentinel'
import { SentinelSimulator } from './sentinel-simulator'

/** Adaptador real do Sentinel no shell Tauri (S1/S2, ADR-014, ADR-020). */
export class TauriSentinelPort implements SentinelPort {
  private fallback = new SentinelSimulator()

  async captureSnapshot(): Promise<EndpointSnapshot> {
    return adaptEndpointSnapshot(await invoke('sentinel_snapshot'))
  }

  async inspectPid(pid: number): Promise<{ process: ProcessRecord; flows: NetworkFlow[] }> {
    return await invoke<{ process: ProcessRecord; flows: NetworkFlow[] }>('sentinel_inspect_pid', { pid })
  }

  async scanPid(pid: number) {
    return adaptScanPair(await invoke('sentinel_scan_pid', { pid }))
  }

  async collectIntegrity(): Promise<IntegrityReport> {
    return await invoke<IntegrityReport>('sentinel_integrity')
  }

  async sampleCase() {
    return this.fallback.sampleCase()
  }
}
