import { describe, expect, it } from 'vitest'
import examples from '../../docs/12-Studio/exemplos-v1.json'
import negatives from '../../docs/12-Studio/rejeicoes-v1.json'
import { inspectPipeline, profilePreview, readDocument, type Pipeline } from '../src/domain/studio'
import { mergeDocuments, packageText, readPackage, seedWorkspace } from '../src/adapters/studio-demo'

describe('intercâmbio do Studio', () => {
  for (const example of examples)
    it('valida ' + example.kind + ' e recusa o controle negativo', () => {
      expect(readDocument(example).kind).toBe(example.kind)
      const change = negatives[example.kind as keyof typeof negatives]
      expect(() => readDocument({ ...example, spec: { ...example.spec, [change.field]: change.value } })).toThrow()
    })
  it('fixa dependências por revisão e digest e importa de forma idempotente', async () => {
    const { items } = await seedWorkspace(),
      profile = items.find((r) => r.doc.kind === 'profile')!.doc
    expect(profilePreview(items, profile).issues).toEqual([])
    expect(
      profilePreview(
        items.filter((r) => r.doc.kind !== 'model'),
        profile,
      ).issues,
    ).not.toEqual([])
    const docs = readPackage(packageText(items.map((r) => r.doc)))
    expect(await mergeDocuments(items, docs)).toEqual(items)
    await expect(mergeDocuments(items, [{ ...profile, presentation: { name: 'Conflito' } }])).rejects.toThrow(
      'Conflito',
    )
  })
  it('detecta ciclo, porta incompatível e referência ausente', async () => {
    const { items } = await seedWorkspace()
    const pipeline = items.find((r) => r.doc.kind === 'pipeline')!.doc.spec as unknown as Pipeline
    expect(inspectPipeline(pipeline)).toEqual(['extrair', 'avaliar'])
    expect(inspectPipeline({ ...pipeline, edges: [{ from: 'avaliar', to: 'extrair' }] })).toContain('tipos')
    expect(inspectPipeline({ ...pipeline, edges: [{ from: 'fantasma', to: 'extrair' }] })).toContain('ausente')
    const nodes = pipeline.nodes.map((n) => ({ ...n, input: 'evidence' as const, output: 'evidence' as const }))
    expect(inspectPipeline({ nodes, edges: [...pipeline.edges, { from: 'avaliar', to: 'extrair' }] })).toContain(
      'ciclo',
    )
  })
})
