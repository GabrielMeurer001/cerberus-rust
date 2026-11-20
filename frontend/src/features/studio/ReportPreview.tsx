import { useEffect, useState } from 'react'
import { adaptReport, coverageLabels, type HistoryEntry, type ScanReport } from '../../domain/contracts'
import type { ScanPort } from '../../domain/port'
import { downloadText } from '../../adapters/studio-demo'
import type { StudioDocument } from '../../domain/studio'

export interface ReportSource {
  history: HistoryEntry[]
  port: Pick<ScanPort, 'result'>
  desktop: boolean
  /** Desktop: relatório já redigido pelo núcleo; o que aparece aqui é o que sai no arquivo. */
  redacted?: (id: string) => Promise<ScanReport>
  /** Desktop: documentos studio-v1 que o núcleo leu dos arquivos reais (modelos e ferramentas). */
  catalog?: () => Promise<{ documents: unknown[]; errors: string[] }>
}
const escapeHtml = (v: string) =>
  v.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!)
const csvCell = (v: string) => '"' + (/^[\s]*[=+@-]/.test(v) ? "'" : '') + v.replaceAll('"', '""') + '"'
export function ReportPreview({ doc, source }: { doc: StudioDocument; source: ReportSource }) {
  const [id, setId] = useState('')
  const [report, setReport] = useState<ScanReport>()
  const [error, setError] = useState('')
  useEffect(() => {
    if (!id) return
    let live = true
    ;(source.redacted ? source.redacted(id) : source.port.result(id).then((result) => result.report))
      .then((loaded) => {
        const parsed = adaptReport(loaded)
        if (parsed.scan_id !== id) throw Error('Relatório de outra sessão.')
        if (live) setReport(parsed)
      })
      .catch(() => {
        if (live) setError('Relatório indisponível para esta sessão.')
      })
    return () => {
      live = false
    }
  }, [source, id])
  const fields: Record<string, string> = report
    ? {
        Origem: source.desktop ? 'Histórico do scanner local' : 'Histórico simulado do navegador',
        Configuração:
          'Scanner ' + report.tool_version + ' · política ' + report.policy_version + ' · snapshot desconhecido',
        Limitações:
          [...new Set(report.subjects.flatMap((s) => s.gaps))].join(' · ') ||
          'Sem lacunas declaradas. A análise cobre somente os estágios registrados.',
        Confiança: 'Nível não informado pelo relatório',
        Avaliações:
          report.findings.map((f) => f.subject_id + ' · ' + f.assessment + ' · ' + f.reason).join('\n') ||
          'Sem avaliações registradas',
        Estágios:
          report.subjects
            .flatMap((s) => (s.stages ?? []).map((stage) => s.subject_id + ' · ' + stage.stage + ' · ' + stage.status))
            .join('\n') || 'Sem estágios registrados por objeto',
        Cobertura:
          Object.entries(coverageLabels)
            .map(([key, label]) => [label, report.subjects.filter((s) => s.read_status === key).length])
            .filter(([, count]) => count)
            .map(([label, count]) => label + ' × ' + count)
            .join(' · ') || 'Nenhum objeto',
        Procedência:
          'Sessão ' +
          report.scan_id +
          ' · ' +
          ([...new Set(report.evidence.map((e) => e.origin + ' ' + e.origin_version))].join(', ') ||
            'Sem evidências registradas'),
      }
    : {
        Origem: 'Demonstração sintética do Report Studio',
        Configuração: 'Snapshot sintético · perfil rápido r1',
        Limitações: 'Conteúdo demonstrativo, sem arquivo examinado',
        Confiança: 'Indisponível',
        Avaliações: 'Sem avaliações registradas',
        Cobertura: 'Nenhum estágio executado',
        Procedência: 'Fixture local do Studio',
      }
  for (const section of doc.spec.optional_sections as string[]) {
    if (section === 'inventory')
      fields.Inventário = report ? report.subjects.map((s) => s.locator).join('\n') : 'Sem objetos nesta demonstração'
    if (section === 'timeline')
      fields['Linha do tempo'] = report
        ? new Date(report.started_unix_ms).toLocaleString('pt-BR') + ' · ' + report.duration_ms + ' ms'
        : 'Sem eventos nesta demonstração'
    if (section === 'charts')
      fields.Distribuição = report
        ? 'Avaliações: ' + report.findings.length + ' · evidências: ' + report.evidence.length
        : 'Sem observações nesta demonstração'
  }
  const format = String(doc.spec.format)
  function exportFile() {
    const prefix = id ? 'relatorio-cerberus' : 'relatorio-demo'
    const entries = Object.entries(fields)
    if (format === 'json') downloadText(prefix + '.json', JSON.stringify(fields, null, 2))
    if (format === 'html')
      downloadText(
        prefix + '.html',
        '<!doctype html><html lang="pt-BR"><meta charset="utf-8"><title>Relatório Cerberus</title><h1>Relatório Cerberus</h1><dl>' +
          entries.map(([k, v]) => '<dt>' + escapeHtml(k) + '</dt><dd>' + escapeHtml(v) + '</dd>').join('') +
          '</dl></html>',
        'text/html',
      )
    if (format === 'csv')
      downloadText(
        prefix + '.csv',
        'Campo,Valor\r\n' + entries.map((pair) => pair.map(csvCell).join(',')).join('\r\n'),
        'text/csv',
      )
    if (format === 'markdown')
      downloadText(
        prefix + '.md',
        entries
          .map(
            ([k, v]) =>
              '## ' +
              k +
              '\n\n' +
              v
                .split(/\r?\n/)
                .map((line) => '    ' + line)
                .join('\n'),
          )
          .join('\n\n'),
        'text/markdown',
      )
    if (format === 'pdf') window.print()
  }
  return (
    <section className="studio-sub">
      <label>
        Fonte do relatório
        <select
          value={id}
          onChange={(e) => {
            setId(e.target.value)
            setReport(undefined)
            setError('')
          }}
        >
          <option value="">Exemplo demonstrativo</option>
          {source.history.map((h) => (
            <option key={h.session.id} value={h.session.id}>
              {h.session.title} · {new Date(h.session.started).toLocaleString('pt-BR')}
            </option>
          ))}
        </select>
      </label>
      {id && !report ? (
        <p role="status">{error || 'Carregando relatório…'}</p>
      ) : (
        <>
          <div className="studio-print">
            <h3>Prévia do relatório</h3>
            <dl className="studio-facts">
              {Object.entries(fields).map(([k, v]) => (
                <div key={k}>
                  <dt>{k}</dt>
                  <dd>
                    {v.slice(0, 2500)}
                    {v.length > 2500 && (
                      <>
                        <span className="studio-screen-only">… (completo na exportação)</span>
                        <span className="studio-print-only">{v.slice(2500)}</span>
                      </>
                    )}
                  </dd>
                </div>
              ))}
            </dl>
          </div>
          {['json', 'markdown', 'html', 'csv', 'pdf'].includes(format) ? (
            <button onClick={exportFile}>
              {format === 'pdf'
                ? 'Imprimir ou salvar PDF'
                : id
                  ? 'Exportar relatório'
                  : 'Exportar relatório demonstrativo'}
            </button>
          ) : (
            <div className="studio-sub">
              <h3>Prévia de mapeamento · {format.toUpperCase()}</h3>
              <p>
                {format === 'sarif'
                  ? 'Achados com regra e localização verificáveis podem gerar resultados SARIF. Inferências sem localização conservam a identificação de sua origem.'
                  : 'Objetos com identidade de conteúdo verificável podem gerar objetos de arquivo STIX. Uma observação estática por si só não estabelece um indicador de inteligência.'}
              </p>
              <p>
                {report
                  ? format === 'sarif'
                    ? report.findings.length + ' avaliações a revisar.'
                    : report.subjects.filter((s) => s.sha256).length + ' objetos com SHA-256 no relatório.'
                  : 'O exemplo sintético não contém objetos elegíveis.'}
              </p>
              <p>Exportação {format.toUpperCase()} pendente de mapeamento e validação de cobertura.</p>
            </div>
          )}
        </>
      )}
    </section>
  )
}
