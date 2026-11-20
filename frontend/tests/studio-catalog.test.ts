import { describe, expect, it } from 'vitest'
import catalog from './fixtures/studio-catalog.json'
import { keyOf, readDocument } from '../src/domain/studio'
import { seedWorkspace, withRealDocuments } from '../src/adapters/studio-demo'

// T-STU-01 (lado do frontend): o catálogo que o núcleo gera dos arquivos reais passa no schema
// studio-v1. O teste Rust tests/studio.rs garante que esta fixture é a saída atual do núcleo.
describe('catálogo real do Studio', () => {
  it('todo documento gerado pelo núcleo passa no schema', () => {
    expect(catalog.length).toBeGreaterThan(0)
    for (const doc of catalog) expect(readDocument(doc).id).toBe(doc.id)
  })
  it('documento real entra no catálogo e substitui a mesma chave', async () => {
    const seed = await seedWorkspace()
    const merged = await withRealDocuments(seed, catalog)
    for (const doc of catalog) expect(merged.items.some(r => keyOf(r.doc) === keyOf(readDocument(doc)))).toBe(true)
    const changed = { ...catalog[0], presentation: { name: 'Renomeado no disco' } }
    const again = await withRealDocuments(merged, [changed])
    expect(again.items.filter(r => keyOf(r.doc) === keyOf(readDocument(changed)))).toHaveLength(1)
    expect(again.items.find(r => r.doc.id === changed.id)?.doc.presentation.name).toBe('Renomeado no disco')
    await expect(withRealDocuments(seed, [{ ...catalog[0], id: 'Inválido!' }])).rejects.toThrow()
  })
})
