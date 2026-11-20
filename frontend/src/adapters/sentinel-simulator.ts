import { REPORT_VERSION, type ScanReport } from '../domain/contracts'
import {
  SENTINEL_VERSION,
  type EndpointSnapshot,
  type IntegrityReport,
  type InvestigationCase,
  type NetworkFlow,
  type OracleCaseView,
  type ProcessRecord,
  type SentinelPort,
} from '../domain/sentinel'

const SEED_TS = 1795080000000

const SEED_PROCESSES: ProcessRecord[] = [
  {
    key: { host_id: 'CERBERUS-PC', boot_id: 179500000, pid: 4, created_at_unix_ms: 0 },
    parent_pid: 0,
    name: 'System',
    access: 'protected_process',
    gaps: ['processo de kernel do sistema sem imagem executável em modo usuário'],
  },
  {
    key: { host_id: 'CERBERUS-PC', boot_id: 179500000, pid: 1420, created_at_unix_ms: SEED_TS - 3_600_000 },
    parent_pid: 980,
    name: 'explorer.exe',
    image_path: 'C:\\Windows\\explorer.exe',
    command_line_redacted: 'C:\\Windows\\explorer.exe',
    user_time_ms: 14200,
    kernel_time_ms: 8300,
    working_set_bytes: 98_450_000,
    access: 'complete',
    artifact: {
      locator: 'C:\\Windows\\explorer.exe',
      observed_at_unix_ms: SEED_TS,
      size: 4_812_304,
      sha256: '4a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b',
      signature_status: 'valid',
      signer: 'Microsoft Windows',
      disk_modified_after_start: false,
    },
  },
  {
    key: { host_id: 'CERBERUS-PC', boot_id: 179500000, pid: 4120, created_at_unix_ms: SEED_TS - 900_000 },
    parent_pid: 1420,
    parent_key: { host_id: 'CERBERUS-PC', boot_id: 179500000, pid: 1420, created_at_unix_ms: SEED_TS - 3_600_000 },
    name: 'orbit-launcher.exe',
    image_path: 'C:\\Games\\Orbit\\orbit-launcher.exe',
    command_line_redacted: 'C:\\Games\\Orbit\\orbit-launcher.exe --profile gamer --token [REDACTED]',
    user_time_ms: 3250,
    kernel_time_ms: 910,
    working_set_bytes: 64_120_000,
    access: 'complete',
    artifact: {
      locator: 'C:\\Games\\Orbit\\orbit-launcher.exe',
      observed_at_unix_ms: SEED_TS,
      size: 2_458_112,
      sha256: '9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e',
      signature_status: 'unsigned',
      disk_modified_after_start: false,
    },
  },
  {
    key: { host_id: 'CERBERUS-PC', boot_id: 179500000, pid: 4680, created_at_unix_ms: SEED_TS - 300_000 },
    parent_pid: 4120,
    parent_key: { host_id: 'CERBERUS-PC', boot_id: 179500000, pid: 4120, created_at_unix_ms: SEED_TS - 900_000 },
    name: 'aurora-updater.exe',
    image_path: 'C:\\Games\\Orbit\\mods\\aurora-updater.exe',
    command_line_redacted: 'C:\\Games\\Orbit\\mods\\aurora-updater.exe --check-cdn',
    user_time_ms: 820,
    kernel_time_ms: 210,
    working_set_bytes: 28_900_000,
    access: 'complete',
    artifact: {
      locator: 'C:\\Games\\Orbit\\mods\\aurora-updater.exe',
      observed_at_unix_ms: SEED_TS,
      size: 1_104_896,
      sha256: '1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d',
      signature_status: 'unsigned',
      disk_modified_after_start: true,
    },
    unbacked_exec_regions: 2,
    rwx_regions: 1,
    modules: [
      {
        name: 'aurora-updater.exe',
        path: 'C:\\Games\\Orbit\\mods\\aurora-updater.exe',
        base_addr: '0x7ff612000000',
        size_bytes: 1_104_896,
        signature_status: 'unsigned',
      },
      {
        name: 'mod_hook_dx11.dll',
        path: 'C:\\Games\\Orbit\\mods\\mod_hook_dx11.dll',
        base_addr: '0x7ff844000000',
        size_bytes: 245_760,
        signature_status: 'unsigned',
      },
    ],
  },
  {
    key: { host_id: 'CERBERUS-PC', boot_id: 179500000, pid: 2910, created_at_unix_ms: 0 },
    parent_pid: 680,
    name: 'SecurityHealthService.exe',
    access: 'access_denied',
    gaps: ['acesso negado a PROCESS_QUERY_LIMITED_INFORMATION (processo protegido PPL)'],
  },
]

const SEED_FLOWS: NetworkFlow[] = [
  {
    flow_id: 'flow-1',
    pid: 4120,
    process_key: SEED_PROCESSES[2].key,
    protocol: 'tcp_ipv4',
    local_addr: '192.168.1.15',
    local_port: 54321,
    remote_addr: '203.0.113.55',
    remote_port: 443,
    tcp_state: 'established',
    observed_at_unix_ms: SEED_TS,
    source: 'iphelper:GetExtendedTcpTable',
  },
  {
    flow_id: 'flow-2',
    pid: 4680,
    process_key: SEED_PROCESSES[3].key,
    protocol: 'tcp_ipv4',
    local_addr: '192.168.1.15',
    local_port: 54399,
    remote_addr: '198.51.100.42',
    remote_port: 8443,
    tcp_state: 'syn_sent',
    observed_at_unix_ms: SEED_TS,
    source: 'iphelper:GetExtendedTcpTable',
  },
  {
    flow_id: 'flow-3',
    pid: 4120,
    process_key: SEED_PROCESSES[2].key,
    protocol: 'udp_ipv4',
    local_addr: '127.0.0.1',
    local_port: 27036,
    observed_at_unix_ms: SEED_TS,
    source: 'iphelper:GetExtendedUdpTable',
  },
]

export class SentinelSimulator implements SentinelPort {
  async capture() {
    return { snapshot: await this.captureSnapshot(), integrity: await this.collectIntegrity() }
  }

  async captureSnapshot(): Promise<EndpointSnapshot> {
    return {
      schema_version: SENTINEL_VERSION,
      snapshot_id: 'snap-sim-01',
      observed_at_unix_ms: SEED_TS,
      duration_ms: 14,
      processes: SEED_PROCESSES.map(p => ({ ...p })),
      services: [
        { name: 'mpssvc', display_name: 'Windows Defender Firewall', state: 'running', pid: 1120 },
        { name: 'WinDefend', display_name: 'Microsoft Defender Antivirus Service', state: 'running', pid: 2910 },
      ],
      flows: SEED_FLOWS.map(f => ({ ...f })),
      drivers: [
        {
          name: 'afd',
          display_name: 'Driver de função auxiliar para Winsock',
          state: 'running',
          image_path: 'C:\\Windows\\System32\\drivers\\afd.sys',
          source: 'scm:EnumServicesStatusExW',
        },
        {
          name: 'OrbitFilterDrv',
          display_name: 'Orbit Mod Overlay Driver',
          state: 'running',
          image_path: 'C:\\Games\\Orbit\\bin\\orbit_drv.sys',
          signature_status: 'unsigned',
          source: 'scm:EnumServicesStatusExW',
        },
      ],
      dns_cache: [
        { name: 'cdn.orbit.exemplo', record_type: 1, flags: 8192, source: 'dnsapi:DnsGetCacheDataTable' },
        { name: 'api.thunderstore.io', record_type: 1, flags: 8192, source: 'dnsapi:DnsGetCacheDataTable' },
      ],
      stages: [
        { stage: 'process_snapshot', status: 'completed', detail: '5 processos enumerados via Toolhelp32' },
        { stage: 'service_inventory', status: 'completed', detail: '2 serviços críticos consultados' },
        { stage: 'network_snapshot', status: 'completed', detail: '3 endpoints TCP/UDP coletados via IP Helper' },
        { stage: 'driver_inventory', status: 'completed', detail: '2 drivers enumerados via SCM (2 em execução)' },
        { stage: 'dns_cache', status: 'completed', detail: '2 entrada(s) no cache DNS local' },
      ],
      gaps: [
        'cobertura parcial de processos: 1 com acesso negado, 1 de kernel/protegido, 0 encerrados durante a leitura',
      ],
    }
  }

  async inspectPid(pid: number): Promise<{ process: ProcessRecord; flows: NetworkFlow[] }> {
    const proc = SEED_PROCESSES.find(p => p.key.pid === pid) ?? SEED_PROCESSES[2]
    const flows = SEED_FLOWS.filter(f => f.pid === proc.key.pid)
    return { process: { ...proc }, flows }
  }

  async scanPid(pid: number): Promise<{ process: ProcessRecord; report: ScanReport }> {
    const { process } = await this.inspectPid(pid)
    const locator = process.image_path ?? `PID-${pid}`
    const scanId = `scan-sentinel-${pid}`
    const suspicious = process.artifact?.signature_status === 'unsigned'
    const gaps = process.artifact?.disk_modified_after_start
      ? ['arquivo em disco foi modificado após o horário de criação do processo em execução']
      : []

    const report: ScanReport = {
      schema_version: REPORT_VERSION,
      scan_id: scanId,
      tool_version: '0.1.0',
      policy_version: '0.5.0',
      started_unix_ms: SEED_TS,
      duration_ms: 28,
      subjects: [
        {
          subject_id: 's0',
          parent_id: null,
          locator,
          size: process.artifact?.size ?? 1024,
          sha256: process.artifact?.sha256 ?? '9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e',
          format: 'pe',
          read_status: 'complete',
          bytes_read: process.artifact?.size ?? 1024,
          gaps,
          stages: [
            { stage: 'signature', status: 'completed', detail: process.artifact?.signature_status ?? 'unsigned' },
            { stage: 'ml', status: 'completed', detail: 'classificador estático em shadow' },
          ],
        },
      ],
      evidence: [
        {
          evidence_id: 'e-s0-sig',
          subject_id: 's0',
          origin: 'authenticode:wintrust',
          origin_version: 'wintrust',
          category: 'observation',
          description: suspicious
            ? 'sem assinatura Authenticode embutida; requer revisão contextual'
            : `assinatura Authenticode válida de "${process.artifact?.signer ?? 'Microsoft'}"`,
        },
      ],
      findings: [
        {
          finding_id: 'f-s0',
          subject_id: 's0',
          policy_version: '0.5.0',
          assessment: suspicious ? 'suspicious' : 'no_evidence_detected',
          engines_applied: ['hash:vazia@desktop', 'yara-x:cerberus-base.yar', 'authenticode:wintrust'],
          evidence_refs: ['e-s0-sig'],
          reason: suspicious
            ? 'executável sem assinatura embutida com padrão de empacotamento; arquivo analisado sem execução'
            : 'plano mínimo satisfeito sem indicador malicioso',
        },
      ],
    }

    const updated: ProcessRecord = {
      ...process,
      artifact: process.artifact
        ? { ...process.artifact, scanner_result_id: scanId }
        : undefined,
    }
    return { process: updated, report }
  }

  async collectIntegrity(): Promise<IntegrityReport> {
    return {
      schema_version: SENTINEL_VERSION,
      report_id: 'integrity-sim-01',
      observed_at_unix_ms: SEED_TS,
      firewall_service: 'active',
      firewall_domain: 'active',
      firewall_private: 'active',
      firewall_public: 'active',
      defender_status: 'active',
      antivirus_health: 'active',
      components: [
        {
          component: 'sfc',
          command: 'sfc /verifyonly',
          verdict: 'intact',
          exit_code: 0,
          duration_ms: 1420,
          summary: 'SFC verificou os arquivos protegidos sem encontrar violações',
          raw_excerpt: 'A Proteção de Recursos do Windows não encontrou nenhuma violação de integridade.',
        },
        {
          component: 'dism',
          command: 'DISM /Online /Cleanup-Image /ScanHealth',
          verdict: 'intact',
          exit_code: 0,
          duration_ms: 2150,
          summary: 'DISM /ScanHealth não detectou corrupção no armazenamento de componentes',
          raw_excerpt: 'Nenhuma corrupção de armazenamento de componentes detectada.',
        },
      ],
      startup_entries: [
        {
          location: 'user_startup_folder',
          name: 'OrbitHelper.lnk',
          target_path: 'C:\\Users\\Gamer\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\OrbitHelper.lnk',
          sha256: '4a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b',
          signature_status: 'unsigned',
        },
        {
          location: 'reg:HKCU\\Run',
          name: 'OrbitUpdater',
          target_path: 'C:\\Games\\Orbit\\mods\\aurora-updater.exe',
          arguments_redacted: '--background --token [REDACTED]',
          sha256: '1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d',
          signature_status: 'unsigned',
        },
        {
          location: 'reg:HKLM\\Winlogon',
          name: 'Shell',
          target_path: 'C:\\Windows\\explorer.exe',
          signature_status: 'valid',
        },
      ],
      scheduled_tasks: [
        {
          path: '\\Orbit\\AuroraSync',
          name: 'AuroraSync',
          enabled: true,
          state: 'ready',
          hidden: true,
          action_path: 'C:\\Games\\Orbit\\mods\\aurora-updater.exe',
          arguments_redacted: '--sync',
          author: 'Orbit Studio',
          signature_status: 'unsigned',
        },
      ],
      wmi_subscriptions: [
        {
          filter_name: 'SCM Event Log Filter',
          query_redacted: 'SELECT * FROM MSFT_SCMEventLogEvent',
          consumer_name: 'SCM Event Log Consumer',
          consumer_kind: 'NTEventLogEventConsumer',
          target_redacted: 'Service Control Manager',
          binding_present: true,
        },
      ],
      baseline_diffs: [
        {
          locator: 'C:\\Games\\Orbit\\mods\\config.ini',
          change: 'modified',
          before_sha256: 'aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
          after_sha256: '9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa',
        },
      ],
      gaps: ['SFC e DISM rodam apenas em modo verificação (/verifyonly e /ScanHealth), sem alterar o sistema'],
    }
  }

  async loadCase(): Promise<{ caseData: InvestigationCase; oracleView: OracleCaseView }> {
    const caseData: InvestigationCase = {
      schema_version: SENTINEL_VERSION,
      case_id: 'case-sim-1432',
      window_start_unix_ms: SEED_TS - 900_000,
      window_end_unix_ms: SEED_TS,
      nodes: [
        {
          node_id: 'proc-4120',
          kind: 'process',
          label: 'orbit-launcher.exe (PID 4120)',
          subject_ref: 'proc-4120',
          observed_at_unix_ms: SEED_TS - 900_000,
        },
        {
          node_id: 'proc-4680',
          kind: 'process',
          label: 'aurora-updater.exe (PID 4680)',
          subject_ref: 'proc-4680',
          observed_at_unix_ms: SEED_TS - 300_000,
        },
        {
          node_id: 'dom-cdn.orbit.exemplo',
          kind: 'domain',
          label: 'cdn.orbit.exemplo',
          subject_ref: 'cdn.orbit.exemplo',
          observed_at_unix_ms: SEED_TS - 295_000,
        },
        {
          node_id: 'net-203.0.113.55:443',
          kind: 'network_connection',
          label: '203.0.113.55:443',
          subject_ref: 'flow-1',
          observed_at_unix_ms: SEED_TS - 290_000,
        },
        {
          node_id: 'file-mod_loader.dll',
          kind: 'file',
          label: 'C:\\Games\\Orbit\\mods\\mod_loader.dll',
          subject_ref: 'C:\\Games\\Orbit\\mods\\mod_loader.dll',
          observed_at_unix_ms: SEED_TS - 280_000,
        },
      ],
      edges: [
        {
          edge_id: 'edge-1',
          from_node: 'proc-4120',
          to_node: 'proc-4680',
          relation: 'started',
          confidence: 'observed',
          evidence_id: 'ev-sysmon-101',
          observed_at_unix_ms: SEED_TS - 300_000,
          note: 'Processo filho vinculado por ProcessKey e horário de criação verificado',
        },
        {
          edge_id: 'edge-2',
          from_node: 'proc-4680',
          to_node: 'net-203.0.113.55:443',
          relation: 'connected_to',
          confidence: 'observed',
          evidence_id: 'ev-flow-1',
          observed_at_unix_ms: SEED_TS - 290_000,
          note: 'Proprietário do socket TCP confirmado na tabela do SO',
        },
        {
          edge_id: 'edge-3',
          from_node: 'net-203.0.113.55:443',
          to_node: 'dom-cdn.orbit.exemplo',
          relation: 'queried_dns',
          confidence: 'temporal_association',
          evidence_id: 'ev-sysmon-102',
          observed_at_unix_ms: SEED_TS - 290_000,
          note: 'Associação temporal entre IP e consulta DNS prévia (incerteza de CDN/cache)',
        },
        {
          edge_id: 'edge-4',
          from_node: 'proc-4680',
          to_node: 'file-mod_loader.dll',
          relation: 'created_file',
          confidence: 'observed',
          evidence_id: 'ev-sysmon-106',
          observed_at_unix_ms: SEED_TS - 280_000,
          note: 'Arquivo criado em disco (Sysmon 11); criação não implica execução',
        },
      ],
      evidence: [
        {
          evidence_id: 'ev-sysmon-101',
          subject_ref: 'proc-4680',
          kind: 'sysmon_process_create',
          observed: true,
          rule_or_model_version: 'sysmon:1',
          confidence: 'alta',
          description: 'Processo filho aurora-updater.exe iniciado por orbit-launcher.exe',
          limitations: [],
        },
        {
          evidence_id: 'ev-sysmon-102',
          subject_ref: 'dom-cdn.orbit.exemplo',
          kind: 'sysmon_dns_query',
          observed: true,
          rule_or_model_version: 'sysmon:22',
          confidence: 'media',
          description: 'Consulta DNS para cdn.orbit.exemplo respondendo 203.0.113.55',
          limitations: ['Resolução DNS pode refletir cache ou CDN compartilhada'],
        },
      ],
      coverage_stages: [
        { stage: 'process_snapshot', status: 'completed', detail: 'Snapshot local completo' },
        { stage: 'sysmon_timeline', status: 'completed', detail: 'Replay de eventos Sysmon 1, 3, 11 e 22' },
      ],
      limitations: [
        'Arquivo aurora-updater.exe em disco foi modificado após o início do processo',
        'Conexão HTTPS na porta 443: conteúdo criptografado não é interceptado por política de privacidade',
      ],
      summary: 'Caso case-sim-1432: 5 entidades, 3 relações comprovadas, 1 associação temporal e 2 evidências registradas.',
    }

    const oracleView: OracleCaseView = {
      case_id: caseData.case_id,
      window_start_unix_ms: caseData.window_start_unix_ms,
      window_end_unix_ms: caseData.window_end_unix_ms,
      verified_entity_ids: caseData.nodes.map(n => n.node_id),
      verified_evidence_ids: caseData.evidence.map(e => e.evidence_id),
      uncollected_scope: caseData.limitations,
      inert_facts: [
        '[ref=ev-sysmon-101] proc-4120 --(Started, Observed)--> proc-4680: Processo filho vinculado por ProcessKey',
        '[ref=ev-sysmon-102] net-203.0.113.55:443 --(QueriedDns, TemporalAssociation)--> dom-cdn.orbit.exemplo: Incerteza de CDN/cache',
      ],
    }

    return { caseData, oracleView }
  }
}
