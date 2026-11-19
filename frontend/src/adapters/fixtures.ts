import { fileName, REPORT_VERSION, type Assessment, type Evidence, type Finding, type GraphNode, type ReadStatus, type Relation, type Review, type ScanReport, type Subject } from '../domain/contracts'

const policy = '0.1.0'
export const examples = [
  { id: 'mod', title: 'Aurora Shader Pack', name: 'aurora-shader-pack.zip', type: 'Mod · ZIP', description: 'Pacote com objetos internos, sinais e lacunas de leitura.', size: '24,8 MB' },
  { id: 'installer', title: 'Orbit Launcher', name: 'orbit-launcher.exe', type: 'Instalador · PE', description: 'Instalador com um possível falso positivo documentado.', size: '8,4 MB' },
  { id: 'archive', title: 'Atlas Texture Kit', name: 'atlas-textures.zip', type: 'Arquivo · ZIP', description: 'Arquivo de exemplo com todos os objetos examinados.', size: '12,1 MB' },
]

interface Row {
  subject: Subject
  evidence: Evidence[]
  finding: Finding
  nodes: GraphNode[]
  relations: Relation[]
  review?: Review
}

interface RowInput {
  id: string
  path: string
  parent?: string
  read?: ReadStatus
  assessment?: Assessment
  reason?: string
  gap?: string
  signal?: string
  review?: Review
  graph?: boolean
}
/** Estrutura PE e etapas fictícias (esquema 0.9.0) para o protótipo mostrar o Inspetor completo. */
function demoPe(packed: boolean, topLevel: boolean): Pick<Subject, 'pe' | 'stages'> {
  const section = (name: string, raw_size: number, entropy_milli: number, characteristics = 0x40000040) =>
    ({ name, virtual_size: raw_size, raw_size, raw_offset: 1024, characteristics, entropy_milli: raw_size ? entropy_milli : undefined })
  return {
    pe: {
      parser: 'simulado', machine: 0x8664, is_64: true, is_dll: false, entry_point_rva: 4096, has_certificate_table: false,
      sections: packed
        ? [section('UPX0', 0, 0, 0xE0000080), section('UPX1', 96_000, 7_910, 0xE0000040), section('.rsrc', 4096, 3_200)]
        : [section('.text', 64_000, 6_120, 0x60000020), section('.rdata', 24_000, 4_870), section('.rsrc', 8192, 3_540)],
      imports: [{ dll: 'KERNEL32.dll', functions: ['LoadLibraryA', 'GetProcAddress'] }],
      has_rich_header: !packed, resource_types: 3,
      anomalies: packed ? ['writable_executable_section', 'high_entropy_section'] : [],
    },
    stages: [
      { stage: 'ml', status: 'disabled', detail: 'nenhum modelo carregado' },
      ...(topLevel ? [packed
        ? { stage: 'signature', status: 'completed' as const }
        : { stage: 'signature', status: 'not_applicable' as const, detail: 'verificada só quando há padrão de empacotamento no arquivo' }] : []),
    ],
  }
}

function row(input: RowInput): Row {
  const { id, path, parent, read = 'complete', assessment = 'no_evidence_detected' } = input
  const size = 128_000 + id.length * 8192
  const subject: Subject = {
    subject_id: id, parent_id: parent ?? null, locator: path,
    size, sha256: null, format: path.endsWith('.zip') ? 'zip' : /\.(exe|dll)$/.test(path) ? 'pe' : 'unknown',
    read_status: read, bytes_read: read === 'complete' ? size : read === 'partial' ? 8192 : 0,
    gaps: input.gap ? [input.gap] : [],
  }
  if (subject.format === 'pe') Object.assign(subject, demoPe(assessment === 'suspicious', !parent))
  const evidence: Evidence[] = input.signal ? [{
    evidence_id: 'ev-' + id, subject_id: id, origin: assessment === 'suspicious' ? 'Heurística de empacotamento' : 'Catálogo sintético',
    origin_version: '1.2.0', category: assessment === 'suspicious' ? 'inference' : 'observation',
    description: input.signal,
  }] : []
  const finding: Finding = {
    finding_id: 'ach-' + id, subject_id: id, policy_version: policy, assessment,
    engines_applied: assessment === 'inconclusive' ? [] : ['Analisador de estruturas (simulado)'],
    evidence_refs: evidence.map(item => item.evidence_id),
    reason: input.reason ?? 'O plano mínimo de análise do objeto foi concluído.',
  }
  const nodes: GraphNode[] = [{ id, subjectId: id, kind: parent ? 'object' : 'file', label: fileName(path) }]
  const relations: Relation[] = parent ? [{
    id: parent + ':' + id, from: parent, to: id, label: 'contém', origin: 'Índice ZIP simulado · v1.0',
  }] : []
  for (const item of evidence) {
    nodes.push({ id: item.evidence_id, subjectId: id, evidenceId: item.evidence_id, kind: 'evidence', label: item.origin })
    relations.push({ id: id + ':' + item.evidence_id, from: id, to: item.evidence_id, label: 'observado em', origin: item.origin + ' · v' + item.origin_version })
    relations.push({ id: item.evidence_id + ':' + finding.finding_id, from: item.evidence_id, to: finding.finding_id, label: 'sustenta', origin: 'Política simulada · v' + policy })
  }
  if (evidence.length) nodes.push({ id: finding.finding_id, subjectId: id, kind: 'finding', label: assessment === 'suspicious' ? 'Suspeito' : 'Ameaça identificada' })
  return { subject, evidence, finding, nodes: input.graph === false ? [] : nodes, relations: input.graph === false ? [] : relations, review: input.review }
}

const mod = [
  row({ id: 'mod-zip', path: 'aurora-shader-pack.zip', read: 'partial', assessment: 'inconclusive',
    gap: 'Três entradas internas não puderam ser examinadas integralmente.', reason: 'Parte do contêiner ficou fora da análise.' }),
  row({ id: 'shader', parent: 'mod-zip', path: 'aurora-shader-pack.zip/shaders/aurora.dll',
    read: 'partial', assessment: 'threat_identified', signal: 'O identificador inerte deste objeto coincide com um registro específico do catálogo fictício.',
    gap: 'Somente a região inicial do objeto foi examinada.', reason: 'Correspondência específica com uma entrada do catálogo de demonstração.' }),
  row({ id: 'locked', parent: 'mod-zip', path: 'aurora-shader-pack.zip/extras/bonus.zip',
    read: 'encrypted', assessment: 'inconclusive', gap: 'O conteúdo interno está criptografado.', reason: 'O índice lista a entrada, mas seu conteúdo permaneceu inacessível.' }),
  row({ id: 'corrupt', parent: 'mod-zip', path: 'aurora-shader-pack.zip/extras/preset.zip',
    read: 'parser_error', assessment: 'inconclusive', gap: 'O índice interno do objeto está inválido.', reason: 'O analisador não conseguiu abrir esta entrada.' }),
  ...['base', 'colours', 'clouds', 'bloom', 'water'].map((name) =>
    row({ id: 'mod-' + name, parent: 'mod-zip', path: 'aurora-shader-pack.zip/' + name + '.bin' })),
]

const installer = [
  row({ id: 'orbit-pe', path: 'orbit-launcher.exe', read: 'partial', assessment: 'suspicious',
    signal: 'Uma heurística de demonstração sinalizou o padrão de empacotamento do instalador.',
    gap: 'Parte do conteúdo empacotado ficou sem análise.', reason: 'O padrão de empacotamento sugere investigação.',
    review: { explanation: 'A revisão simulada encontrou o mesmo padrão na amostra de referência do distribuidor.',
      reference: 'Amostra de referência Orbit Launcher · revisão simulada 1',
      guidance: 'Confira a origem do download e compare o hash com o publicado pelo distribuidor, se disponível.' } }),
]

const archive = [
  row({ id: 'atlas-zip', path: 'atlas-textures.zip' }),
  ...['stone', 'linen', 'slate', 'sand', 'grass', 'wood', 'water'].map((name) =>
    row({ id: 'atlas-' + name, parent: 'atlas-zip', path: 'atlas-textures.zip/' + name + '.dds' })),
]

export function rowsFor(selection: string[], burst = false) {
  if (burst) {
    return Array.from({ length: 1000 }, (_, i) => {
      const id = 'carga-' + i
      return row({ id, path: id + '.bin', parent: i > 0 && i < 400 ? 'carga-0' : undefined, graph: i < 400 })
    })
  }
  return selection.flatMap(id => id === 'mod' ? mod : id === 'installer' ? installer : id === 'archive' ? archive : [])
}

export function fixtureTitle(ids: string[]) {
  const names = ids.map(id => examples.find(example => example.id === id)?.name ?? id)
  return names.length > 1 ? names[0] + ' +' + (names.length - 1) : names[0]
}

export function fixtureReport(id: string, rows: Row[], started: number, duration: number): ScanReport {
  return {
    schema_version: REPORT_VERSION, scan_id: id, tool_version: '0.1.0 (simulação)', policy_version: policy,
    started_unix_ms: started, duration_ms: duration,
    subjects: rows.map(item => item.subject),
    evidence: rows.flatMap(item => item.evidence),
    findings: rows.map(item => item.finding),
  }
}

export function fixtureReviews(rows: Row[]) {
  return Object.fromEntries(rows.flatMap(item => item.review ? [[item.subject.subject_id, item.review] as const] : []))
}
