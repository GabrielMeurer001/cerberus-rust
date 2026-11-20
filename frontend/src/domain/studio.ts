import { Validator, type Schema } from '@cfworker/json-schema'
import schema from '../../../docs/12-Studio/studio-v1.schema.json'

export type Kind =
  | 'model'
  | 'pipeline'
  | 'profile'
  | 'policy'
  | 'resources'
  | 'benchmark'
  | 'knowledge'
  | 'tool'
  | 'plugin'
  | 'report'
  | 'theme'
export interface Pin {
  id: string
  revision: number
  sha256: string
}
export interface PipelineNode {
  id: string
  component: Pin
  input: 'bytes' | 'features' | 'evidence'
  output: 'features' | 'evidence'
  when: string
  on_failure: string
  timeout_ms: number
}
export interface Pipeline {
  nodes: PipelineNode[]
  edges: { from: string; to: string }[]
}
export interface StudioDocument {
  kind: Kind
  schema_version: 1
  id: string
  revision: number
  presentation: { name: string; description?: string; mascot?: string; color?: string; icon?: string }
  spec: Record<string, unknown>
}

const validator = new Validator(schema as Schema, '2020-12')
export function readDocument(value: unknown): StudioDocument {
  const result = validator.validate(value)
  if (!result.valid) {
    const error = result.errors.at(-1)
    throw new Error('Documento Studio v1 inválido. Confira ' + (error?.instanceLocation || 'a estrutura') + '.')
  }
  return value as StudioDocument
}

export const keyOf = (doc: StudioDocument) => [doc.kind, doc.id, doc.revision].join('/')
export interface Revision {
  doc: StudioDocument
  pin: Pin
}
export async function revision(doc: StudioDocument): Promise<Revision> {
  const bytes = new TextEncoder().encode(JSON.stringify(doc))
  const hash = await crypto.subtle.digest('SHA-256', bytes)
  return {
    doc,
    pin: {
      id: doc.id,
      revision: doc.revision,
      sha256: Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, '0')).join(''),
    },
  }
}
export function resolve(items: Revision[], pin: Pin, kind?: Kind) {
  return items.find(
    (r) =>
      (!kind || r.doc.kind === kind) &&
      r.pin.id === pin.id &&
      r.pin.revision === pin.revision &&
      r.pin.sha256 === pin.sha256,
  )
}
export function dependencies(doc: StudioDocument): { pin: Pin; kind?: Kind }[] {
  if (doc.kind === 'profile')
    return (['pipeline', 'policy', 'resources'] as const).map((kind) => ({ kind, pin: doc.spec[kind] as Pin }))
  if (doc.kind === 'pipeline') return (doc.spec.nodes as PipelineNode[]).map((node) => ({ pin: node.component }))
  return []
}
export function inspectPipeline(pipeline: Pipeline) {
  const nodes = new Map(pipeline.nodes.map((n) => [n.id, n]))
  if (nodes.size !== pipeline.nodes.length) return 'Há identificadores de etapa repetidos.'
  const pending = new Map(pipeline.nodes.map((n) => [n.id, 0]))
  const next = new Map<string, string[]>()
  for (const edge of pipeline.edges) {
    const from = nodes.get(edge.from),
      to = nodes.get(edge.to)
    if (!from || !to) return 'Uma conexão aponta para uma etapa ausente.'
    if (from.output !== to.input) return 'A saída e a entrada da conexão têm tipos diferentes.'
    pending.set(to.id, pending.get(to.id)! + 1)
    next.set(from.id, [...(next.get(from.id) ?? []), to.id])
  }
  const order = [...nodes.keys()].filter((id) => !pending.get(id))
  for (const id of order)
    for (const target of next.get(id) ?? []) {
      const count = pending.get(target)! - 1
      pending.set(target, count)
      if (count === 0) order.push(target)
    }
  return order.length === nodes.size ? order : 'O pipeline contém um ciclo.'
}

export function profilePreview(items: Revision[], doc: StudioDocument) {
  const issues: string[] = []
  const selected: Revision[] = []
  for (const dep of dependencies(doc)) {
    const part = resolve(items, dep.pin, dep.kind)
    if (!part) {
      issues.push('Revisão ausente: ' + dep.pin.id)
      continue
    }
    selected.push(part)
    if (part.doc.kind === 'pipeline') {
      const result = inspectPipeline(part.doc.spec as unknown as Pipeline)
      if (typeof result === 'string') issues.push(result)
      for (const node of part.doc.spec.nodes as PipelineNode[]) {
        const component = resolve(items, node.component)
        if (!component || !['model', 'tool', 'plugin'].includes(component.doc.kind)) {
          issues.push('Componente ausente ou incompatível: ' + node.id)
        } else {
          selected.push(component)
          if (component.doc.kind === 'model' && component.doc.spec.feature_schema !== 'ember-v3/cerberus-1')
            issues.push('Modelo com esquema de features incompatível: ' + node.id)
        }
      }
    }
    if (part.doc.kind === 'policy' && Number(part.doc.spec.review_low) >= Number(part.doc.spec.review_high))
      issues.push('Faixa de revisão inválida.')
  }
  return { selected, issues }
}
