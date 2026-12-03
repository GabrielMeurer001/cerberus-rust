import { expect, test } from 'vitest'
import { CAT_PROFILES, getCatProfile, isCatId } from '../src/ui/PixelMascot'

test('catálogo de gatinhos expõe seis perfis distintos com fallback seguro', () => {
  expect(CAT_PROFILES.map(c => c.id)).toEqual(['momo', 'sumi', 'yuki', 'tora', 'kuro', 'nori'])
  expect(isCatId('sumi')).toBe(true)
  expect(isCatId('cerby')).toBe(false)
  expect(getCatProfile('tora').name).toBe('Tora')
  expect(getCatProfile('desconhecido').id).toBe('momo')
})
