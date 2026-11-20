import { describe, expect, it } from 'vitest'
import { QuarantineSimulator } from '../src/adapters/quarantine-simulator'

describe('quarentena simulada', () => {
  it('simula restauração e re-isolamento preservando a trilha auditável', () => {
    const port = new QuarantineSimulator()
    const initial = port.list()
    const target = initial.find(item => item.status === 'isolated')!
    const beforeTrail = target.trail.length

    const restored = port.restore(target.id)
    const afterRestore = restored.find(item => item.id === target.id)!
    expect(afterRestore.status).toBe('restored')
    expect(afterRestore.trail).toHaveLength(beforeTrail + 1)
    expect(afterRestore.trail.at(-1)?.action).toContain('Restaurado')

    const reisolated = port.reisolate(target.id)
    const afterReisolate = reisolated.find(item => item.id === target.id)!
    expect(afterReisolate.status).toBe('isolated')
    expect(afterReisolate.trail).toHaveLength(beforeTrail + 2)
  })
})
