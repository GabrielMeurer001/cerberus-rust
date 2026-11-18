import { expect, test } from 'vitest'
import { lineage } from '../src/features/graph/GraphPanel'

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
