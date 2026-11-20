import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

// A9: no pacote desktop, nenhuma tela simulada pode parecer real. Cada tela que mostra dados de
// simulador declara isso na própria interface.
const features = join(__dirname, '../src/features')
const labelled: [string, RegExp][] = [
  ['quarantine/QuarantinePage.tsx', /Simulação em memória/],
  ['knowledge/KnowledgePage.tsx', /Prévia: busca local na coleção oficial/],
  ['studio/PipelineSimulation.tsx', /· simulação/],
  ['studio/IntegrationPreviews.tsx', /· simulação/],
  ['studio/ResearchViews.tsx', /Dados sintéticos/],
]
// Usa o simulador só no navegador; no desktop o caminho é o núcleo real.
const browserOnly = ['scan/NewScanPage.tsx']

function files(dir: string): string[] {
  return readdirSync(dir).flatMap(name => {
    const path = join(dir, name)
    return statSync(path).isDirectory() ? files(path) : [path]
  })
}

describe('telas simuladas no desktop', () => {
  it('cada tela simulada mostra o selo', () => {
    for (const [file, label] of labelled) expect(readFileSync(join(features, file), 'utf8'), file).toMatch(label)
  })
  it('tela nova que importa simulador entra na lista', () => {
    const known = [...labelled.map(([f]) => f), ...browserOnly]
    const importers = files(features)
      .filter(f => /simulator'/.test(readFileSync(f, 'utf8')))
      .map(f => f.slice(features.length + 1).replaceAll(String.fromCharCode(92), '/'))
    for (const file of importers) expect(known, file).toContain(file)
  })
})
