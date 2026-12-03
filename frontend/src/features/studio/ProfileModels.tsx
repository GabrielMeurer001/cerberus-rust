import { useState } from 'react'
import { mergeDocuments, type Workspace } from '../../adapters/studio-demo'
import { keyOf, resolve, type Pin, type Pipeline, type StudioDocument } from '../../domain/studio'

/** A edição cria uma revisão de pipeline. O perfil ativo continua fixado à revisão anterior. */
export function ProfileModels({
  doc,
  workspace,
  commit,
  select,
}: {
  doc: StudioDocument
  workspace: Workspace
  commit: (w: Workspace) => Promise<void>
  select: (pin: Pin) => void
}) {
  const [status, setStatus] = useState('')
  const [pending, setPending] = useState<{ hash: string; checked: boolean }>()
  const record = resolve(workspace.items, doc.spec.pipeline as Pin, 'pipeline')
  if (!record) return null
  const pipeline = record.doc.spec as unknown as Pipeline
  const models = workspace.items.filter((r) => r.doc.kind === 'model')
  async function toggle(pin: Pin) {
    if (!record) return
    setPending({ hash: pin.sha256, checked: !pipeline.nodes.some((n) => n.component.sha256 === pin.sha256) })
    try {
      const matching = pipeline.nodes.filter((n) => n.component.sha256 === pin.sha256)
      const ids = new Set(matching.map((n) => n.id))
      const nodes = pipeline.nodes.filter((n) => !ids.has(n.id))
      const edges = pipeline.edges.filter((e) => !ids.has(e.from) && !ids.has(e.to))
      if (!matching.length) {
        const parent = nodes.find((n) => n.output === 'features')
        if (!parent) throw Error('Este modelo requer uma etapa com saída de features.')
        const id = 'ml-' + crypto.randomUUID().slice(0, 8)
        nodes.push({
          id,
          component: pin,
          input: 'features',
          output: 'evidence',
          when: 'applicable',
          on_failure: 'record_gap',
          timeout_ms: 500,
        })
        edges.push({ from: parent.id, to: id })
      }
      const next: StudioDocument = {
        ...record.doc,
        id: 'pipeline-' + crypto.randomUUID(),
        revision: 1,
        presentation: { name: 'Pipeline · ' + doc.presentation.name.slice(0, 100) },
        spec: { nodes, edges },
      }
      const items = await mergeDocuments(workspace.items, [next])
      await commit({ ...workspace, items })
      select(items.find((r) => keyOf(r.doc) === keyOf(next))!.pin)
      setStatus('Seleção atualizada no rascunho. Salve a revisão do perfil.')
    } catch (e) {
      setStatus(e instanceof Error ? e.message : 'Falha ao atualizar o modelo.')
    } finally {
      setPending(undefined)
    }
  }
  return (
    <fieldset>
      <legend>Modelos selecionados no perfil simulado</legend>
      {models.map((r) => (
        <label className="studio-check" key={r.pin.sha256}>
          <input
            type="checkbox"
            disabled={Boolean(pending)}
            checked={
              pending?.hash === r.pin.sha256
                ? pending.checked
                : pipeline.nodes.some((n) => n.component.sha256 === r.pin.sha256)
            }
            onChange={() => toggle(r.pin)}
          />
          {r.doc.presentation.name} · r{r.doc.revision}
        </label>
      ))}
      <p role="status">{status}</p>
    </fieldset>
  )
}
