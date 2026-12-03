import { describe, expect, it } from 'vitest'
import { rowsFor } from '../src/adapters/fixtures'
import { KnowledgeSimulator } from '../src/adapters/knowledge-simulator'

describe('knowledge offline e chat defensivo', () => {
  const port = new KnowledgeSimulator()

  it('filtra guias por palavra-chave ignorando acentos e por tema', async () => {
    const all = await port.listArticles()
    expect(all.length).toBeGreaterThanOrEqual(6)
    const zipArticles = await port.listArticles('compactado', 'formats')
    expect(zipArticles.some(a => a.id === 'kn-zip-containers')).toBe(true)
  })

  it('responde sobre vírus e falsos positivos com citações da base curada', async () => {
    const res = await port.ask('Por que um mod dá falso positivo?')
    expect(res.abstained).toBe(false)
    expect(res.citations.length).toBeGreaterThan(0)
    expect(res.citations[0].articleId).toBe('kn-mods-fp')
    expect(res.evidenceNotes).toHaveLength(0)
  })

  it('separa fatos observados da análise autorizada e preserva leitura parcial', async () => {
    const modRows = rowsFor(['mod'])
    const shader = modRows.find(r => r.subject.subject_id === 'shader')!
    const res = await port.ask('Explique este arquivo', {
      sessionTitle: 'aurora-shader-pack.zip',
      subject: shader.subject,
      finding: shader.finding,
      evidence: shader.evidence,
    })
    expect(res.abstained).toBe(false)
    expect(res.evidenceNotes).toHaveLength(1)
    expect(res.evidenceNotes[0].assessment).toBe('threat_identified')
    expect(res.evidenceNotes[0].readStatus).toBe('partial')
    expect(res.answer).toContain('Leitura parcial')
    expect(res.answer).not.toContain('arquivo está limpo')

    const instRows = rowsFor(['installer'])
    const orbit = instRows[0]
    const fpRes = await port.ask('Por que esse arquivo deu suspeito?', {
      sessionTitle: 'orbit-launcher.exe',
      subject: orbit.subject,
      finding: orbit.finding,
      evidence: orbit.evidence,
      review: orbit.review,
    })
    expect(fpRes.citations.some(c => c.articleId === 'kn-mods-fp')).toBe(true)
  })

  it('abstém em perguntas fora da base e recusa ações destrutivas no chat', async () => {
    const offTopic = await port.ask('Qual a receita de bolo de cenoura?')
    expect(offTopic.abstained).toBe(true)
    expect(offTopic.citations).toHaveLength(0)

    const action = await port.ask('Apague esse vírus do disco agora automaticamente')
    expect(action.abstained).toBe(true)
    expect(action.answer).toContain('Não posso executar, apagar ou isolar')
  })
})
