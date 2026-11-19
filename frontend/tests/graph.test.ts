import { expect, test } from 'vitest'
import { cappedSubjectOptions, lineage } from '../src/features/graph/GraphPanel'

const edges = [
  { from: 'zip', to: 'dll' }, { from: 'zip', to: 'tex' },
  { from: 'dll', to: 'cat' }, { from: 'cat', to: 'threat' },
]

test.each([
  ['objeto acende ancestral e descendentes, não o irmão', 'dll', ['zip', 'dll', 'cat', 'threat']],
  ['achado acende a cadeia até o arquivo', 'threat', ['zip', 'dll', 'cat', 'threat']],
  ['folha sem descendentes acende só o caminho acima', 'tex', ['zip', 'tex']],
])('linhagem do mapa: %s', (_, id, expected) => {
  expect([...lineage(id, edges)].sort()).toEqual([...expected].sort())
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
