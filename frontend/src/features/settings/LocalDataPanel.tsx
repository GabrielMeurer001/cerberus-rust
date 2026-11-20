import { Database, Search, Trash2 } from 'lucide-react'
import { useState } from 'react'
import type { Sighting } from '../../adapters/tauri-scan'
import { assessmentLabels, fileName } from '../../domain/contracts'
import { Banner, PanelTitle } from '../../ui/primitives'

export interface LocalData {
  findHash: (sha256: string) => Promise<Sighting[]>
  clear: () => Promise<number>
}

/** Histórico local do desktop (ADR-011, ADR-014): busca por SHA-256 e exclusão confirmada. */
export function LocalDataPanel({ data }: { data: LocalData }) {
  const [hash, setHash] = useState('')
  const [found, setFound] = useState<Sighting[]>()
  const [error, setError] = useState('')
  const [confirming, setConfirming] = useState(false)
  const [status, setStatus] = useState('')

  async function search() {
    setError('')
    try { setFound(await data.findHash(hash)) }
    catch (e) { setFound(undefined); setError(e instanceof Error ? e.message : String(e)) }
  }

  async function clear() {
    setConfirming(false)
    setError('')
    try {
      const removed = await data.clear()
      setFound(undefined)
      setStatus(removed === 1 ? '1 análise apagada.' : `${removed} análises apagadas.`)
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
  }

  return <section className="panel">
    <PanelTitle title="Dados locais" icon={<Database size={20} aria-hidden="true" />} />
    <div className="settings-body">
      <form className="hash-search" role="search" onSubmit={event => { event.preventDefault(); void search() }}>
        <label htmlFor="hash-input">Procurar SHA-256 no histórico</label>
        <div className="home-name-row">
          <input id="hash-input" className="mono" type="text" inputMode="text" spellCheck={false} maxLength={64}
            value={hash} onChange={event => setHash(event.target.value)} placeholder="64 caracteres hexadecimais" />
          <button className="button secondary compact" type="submit" disabled={!hash.trim()}><Search aria-hidden="true" />Procurar</button>
        </div>
      </form>
      {found && (found.length ? <ul className="hash-results" aria-label="Ocorrências do hash">
        {found.map(s => <li key={s.scan_id + s.subject_id}>
          <a href={'#/resultado/' + s.scan_id}>{fileName(s.locator)}</a>
          <small>{new Date(s.started_unix_ms).toLocaleString('pt-BR')} · {s.assessment ? assessmentLabels[s.assessment] : 'sem achado gravado'}</small>
        </li>)}
      </ul> : <p role="status">Esse hash não aparece em nenhuma análise gravada.</p>)}
      <small>O histórico fica só neste computador, em %LOCALAPPDATA%\Cerberus\historico.sqlite.</small>
      {confirming
        ? <Banner tone="danger" action={<>
            <button className="button danger compact" type="button" onClick={() => void clear()}><Trash2 aria-hidden="true" />Apagar tudo</button>
            <button className="button secondary compact" type="button" onClick={() => setConfirming(false)}>Cancelar</button>
          </>}>Apagar todas as análises gravadas? Não dá para desfazer. Para guardar uma cópia antes, use <span className="mono">cerberus backup historico</span>.</Banner>
        : <button className="button secondary compact" type="button" onClick={() => { setStatus(''); setConfirming(true) }}><Trash2 aria-hidden="true" />Apagar histórico local…</button>}
      {status && <p className="settings-feedback" role="status">{status}</p>}
      {error && <Banner tone="danger">{error}</Banner>}
    </div>
  </section>
}
