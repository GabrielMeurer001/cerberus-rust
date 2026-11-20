import fixtures from '../../../docs/12-Studio/exemplos-v1.json'
import manifest from '../../../models/lgbm-ember2024-g1/manifest.json'
import g1 from '../../../models/lgbm-ember2024-g1/g1_report.json'
import { keyOf, readDocument, revision, type Kind, type Revision, type StudioDocument } from '../domain/studio'

export { manifest, g1 }
export const sourceFile = 'models/lgbm-ember2024-g1/g1_report.json'
const names: Record<Kind, string> = {
  model: 'Classificador de exemplo',
  tool: 'Extrator PE',
  plugin: 'Adaptador isolado',
  pipeline: 'Inspeção estática',
  profile: 'Rápido',
  policy: 'Revisão determinística',
  resources: 'CPU local',
  benchmark: 'Avaliação sintética',
  knowledge: 'Manual de análise',
  report: 'Relatório técnico',
  theme: 'Ameixa',
}
const storageKey = 'cerberus.studio.workspace.v1'
export interface Workspace {
  items: Revision[]
  active: string
  warning?: string
  token?: string
}
let temporary: Workspace | undefined
export async function seedWorkspace(): Promise<Workspace> {
  const items: Revision[] = []
  for (const kind of [
    'model',
    'tool',
    'plugin',
    'policy',
    'resources',
    'pipeline',
    'profile',
    'knowledge',
    'report',
    'theme',
    'benchmark',
  ] as Kind[]) {
    const doc = readDocument(structuredClone(fixtures.find((row) => row.kind === kind)))
    doc.id = 'demo-' + kind
    doc.presentation = { name: names[kind] }
    const pin = (k: Kind) => items.find((r) => r.doc.kind === k)!.pin
    if (kind === 'pipeline')
      doc.spec = {
        nodes: [
          {
            id: 'extrair',
            component: pin('tool'),
            input: 'bytes',
            output: 'features',
            when: 'applicable',
            on_failure: 'record_gap',
            timeout_ms: 500,
          },
          {
            id: 'avaliar',
            component: pin('model'),
            input: 'features',
            output: 'evidence',
            when: 'applicable',
            on_failure: 'record_gap',
            timeout_ms: 500,
          },
        ],
        edges: [{ from: 'extrair', to: 'avaliar' }],
      }
    if (kind === 'profile') doc.spec = { pipeline: pin('pipeline'), policy: pin('policy'), resources: pin('resources') }
    items.push(await revision(doc))
  }
  const fast = items.find((r) => r.doc.kind === 'profile')!.doc
  for (const [id, name] of Object.entries({
    smart: 'Inteligente',
    game: 'Gamer',
    full: 'Completo',
    forensic: 'Forense',
    eco: 'Baixo consumo',
    research: 'Pesquisa',
    custom: 'Personalizado',
  })) {
    const budgets: Record<string, [number, number, number]> = {
      smart: [60, 512, 2],
      game: [20, 256, 1],
      full: [80, 1024, 3],
      forensic: [70, 1024, 2],
      eco: [15, 128, 1],
      research: [90, 2048, 4],
      custom: [50, 256, 1],
    }
    const [cpu_percent, ram_mib, parallelism] = budgets[id]
    const base = items.find((r) => r.doc.kind === 'resources')!.doc
    const resource = await revision({
      ...base,
      id: 'demo-budget-' + id,
      presentation: { name: 'Limites · ' + name },
      spec: { ...base.spec, cpu_percent, ram_mib, parallelism },
    })
    items.push(
      resource,
      await revision({
        ...fast,
        id: 'demo-' + id,
        presentation: { name },
        spec: { ...fast.spec, resources: resource.pin },
      }),
    )
  }
  return { items, active: keyOf(fast) }
}
export function packageText(docs: StudioDocument[]) {
  return JSON.stringify({ format: 'cerberus-studio-preview/1', documents: docs }, null, 2)
}
export function readPackage(raw: string): StudioDocument[] {
  if (raw.length > 1_048_576) throw new Error('O pacote ultrapassa 1 MiB.')
  const value: unknown = JSON.parse(raw)
  if (
    typeof value === 'object' &&
    value !== null &&
    'format' in value &&
    value.format === 'cerberus-studio-preview/1' &&
    'documents' in value
  ) {
    if (!Array.isArray(value.documents) || !value.documents.length || value.documents.length > 200)
      throw new Error('Quantidade de revisões inválida.')
    return value.documents.map(readDocument)
  }
  return [readDocument(value)]
}
export async function mergeDocuments(current: Revision[], docs: StudioDocument[]) {
  const byKey = new Map(current.map((item) => [keyOf(item.doc), item]))
  for (const doc of docs) {
    const item = await revision(readDocument(doc))
    const existing = byKey.get(keyOf(doc))
    if (existing && existing.pin.sha256 !== item.pin.sha256)
      throw new Error('Conflito de conteúdo na mesma revisão: ' + doc.id)
    byKey.set(keyOf(doc), item)
  }
  if (byKey.size > 200) throw new Error('O catálogo de demonstração comporta 200 revisões.')
  return [...byKey.values()]
}
/** Junta ao catálogo local os documentos lidos dos arquivos reais. O arquivo é a fonte da verdade:
 *  a mesma chave é substituída. Cada documento passa pelo schema em `mergeDocuments`. */
export async function withRealDocuments(workspace: Workspace, docs: unknown[]): Promise<Workspace> {
  const parsed = docs.map(readDocument)
  const keys = new Set(parsed.map(keyOf))
  const items = await mergeDocuments(workspace.items.filter((r) => !keys.has(keyOf(r.doc))), parsed)
  return { ...workspace, items }
}

export async function loadWorkspace(): Promise<Workspace> {
  if (temporary) return temporary
  try {
    const raw = localStorage.getItem(storageKey)
    if (!raw) return seedWorkspace()
    const data: unknown = JSON.parse(raw)
    if (
      !data ||
      typeof data !== 'object' ||
      !('catalog' in data) ||
      typeof data.catalog !== 'string' ||
      !('active' in data) ||
      typeof data.active !== 'string'
    )
      throw Error()
    const items = await mergeDocuments([], readPackage(data.catalog))
    if (fixtures.some((fixture) => !items.some((r) => r.doc.kind === fixture.kind))) throw Error()
    if (!items.some((r) => r.doc.kind === 'profile' && keyOf(r.doc) === data.active)) throw Error()
    return {
      items,
      active: data.active,
      token: 'token' in data && typeof data.token === 'string' ? data.token : undefined,
    }
  } catch {
    return {
      ...(await seedWorkspace()),
      warning: 'Não foi possível ler o catálogo local. A demonstração foi aberta com os exemplos.',
    }
  }
}
export async function saveWorkspace(workspace: Workspace): Promise<Workspace> {
  const write = () => {
    let existing: string | null
    try {
      existing = localStorage.getItem(storageKey)
    } catch {
      existing = null
    }
    if (existing) {
      let previous: unknown
      try {
        previous = JSON.parse(existing)
      } catch {
        throw Error('Catálogo local ilegível. Exporte a cópia antes de restaurar.')
      }
      if (
        !previous ||
        typeof previous !== 'object' ||
        ('token' in previous ? previous.token : undefined) !== workspace.token
      )
        throw Error('O catálogo mudou em outra aba. Reabra o Studio antes de salvar.')
    }
    const catalog = packageText(workspace.items.map((r) => r.doc))
    if (new Blob([catalog]).size > 1_048_576) throw new Error('O catálogo ultrapassa 1 MiB.')
    const token = crypto.randomUUID()
    try {
      localStorage.setItem(storageKey, JSON.stringify({ catalog, active: workspace.active, token }))
      temporary = undefined
      return { ...workspace, token, warning: undefined }
    } catch {
      temporary = {
        ...workspace,
        warning: 'Alterações disponíveis somente durante esta visita. Não foi possível salvar localmente.',
      }
      return temporary
    }
  }
  return navigator.locks ? navigator.locks.request(storageKey, write) : write()
}
export function downloadText(name: string, text: string, type = 'application/json') {
  const url = URL.createObjectURL(new Blob([text], { type }))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
