import { expect, test } from 'vitest'
import { rowsFor } from '../src/adapters/fixtures'
import { cappedSubjectOptions, lineage } from '../src/features/graph/GraphPanel'

const edges = [
  { from: 'zip', to: 'dll', label: 'contém' as const },
  { from: 'zip', to: 'tex', label: 'contém' as const },
  { from: 'cat', to: 'dll', label: 'observado em' as const },
  { from: 'cat', to: 'threat', label: 'sustenta' as const },
]

test.each([
  ['objeto acende ancestral e descendentes, não o irmão', 'dll', ['zip', 'dll', 'cat', 'threat']],
  ['achado acende a cadeia até o arquivo', 'threat', ['zip', 'dll', 'cat', 'threat']],
  ['folha sem descendentes acende só o caminho acima', 'tex', ['zip', 'tex']],
])('linhagem do mapa: %s', (_, id, expected) => {
  expect([...lineage(id, edges)].sort()).toEqual([...expected].sort())
})

test('fixtures do simulador padronizam direção evidência -> sujeito em observado em', () => {
  const relations = rowsFor(['mod']).flatMap(r => r.relations)
  const observed = relations.filter(r => r.label === 'observado em')
  expect(observed.length).toBeGreaterThan(0)
  expect(observed.every(r => r.from.startsWith('ev-') && !r.to.startsWith('ev-'))).toBe(true)
})

test('filtro de arquivo do mapa limita opções de DOM mantendo seleção ativa', () => {
  const nodes = Array.from({ length: 500 }, (_, i) => ({
    id: `n-s${i}`, subjectId: `s${i}`, kind: 'file' as const, label: `arq-${i}.dll`,
  }))
  const capped = cappedSubjectOptions(nodes, 's450', 200)
  expect(capped.truncated).toBe(true)
  expect(capped.total).toBe(500)
  expect(capped.items).toHaveLength(201)
  expect(capped.items.some(item => item.subjectId === 's450')).toBe(true)
})
