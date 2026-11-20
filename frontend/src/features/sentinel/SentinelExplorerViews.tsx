import { HardDrive, KeyRound, Search } from 'lucide-react'
import { useState } from 'react'
import type {
  DriverRecord,
  IntegrityReport,
} from '../../domain/sentinel'
import { number } from '../../ui/format'
import { Badge, Empty, PanelTitle } from '../../ui/primitives'

const signatureLabel = (status?: string | null) =>
  status === 'valid' ? 'Válida' : status === 'unsigned' ? 'Sem assinatura' : status ?? 'Não verificada'
const signatureTone = (status?: string | null) =>
  status === 'valid' ? 'success' : status === 'unsigned' ? 'warning' : 'neutral'
const shortHash = (hash?: string | null) => (hash ? `${hash.slice(0, 8)}…${hash.slice(-8)}` : '—')

type PersistenceKind = 'all' | 'folder' | 'registry' | 'tasks' | 'wmi'

export function PersistenceView({ integrity }: { integrity: IntegrityReport }) {
  const [query, setQuery] = useState('')
  const [kind, setKind] = useState<PersistenceKind>('all')
  const [attentionOnly, setAttentionOnly] = useState(false)

  const needle = query.trim().toLowerCase()
  const startup = integrity.startup_entries.filter(e => {
    const isReg = e.location.startsWith('reg:')
    if (kind === 'folder' && isReg) return false
    if (kind === 'registry' && !isReg) return false
    if (kind === 'tasks' || kind === 'wmi') return false
    if (attentionOnly && e.signature_status === 'valid') return false
    if (!needle) return true
    return (
      e.name.toLowerCase().includes(needle) ||
      e.location.toLowerCase().includes(needle) ||
      e.target_path.toLowerCase().includes(needle) ||
      (e.arguments_redacted?.toLowerCase().includes(needle) ?? false)
    )
  })

  const tasks = (integrity.scheduled_tasks ?? []).filter(t => {
    if (kind !== 'all' && kind !== 'tasks') return false
    if (attentionOnly && !t.hidden && (!t.action_path || t.signature_status === 'valid')) return false
    if (!needle) return true
    return (
      t.name.toLowerCase().includes(needle) ||
      t.path.toLowerCase().includes(needle) ||
      (t.action_path?.toLowerCase().includes(needle) ?? false) ||
      (t.author?.toLowerCase().includes(needle) ?? false)
    )
  })

  const wmi = (integrity.wmi_subscriptions ?? []).filter(w => {
    if (kind !== 'all' && kind !== 'wmi') return false
    if (attentionOnly && w.consumer_kind === 'NTEventLogEventConsumer' && w.consumer_name === 'SCM Event Log Consumer') {
      return false
    }
    if (!needle) return true
    return (
      w.filter_name.toLowerCase().includes(needle) ||
      w.consumer_name.toLowerCase().includes(needle) ||
      w.consumer_kind.toLowerCase().includes(needle) ||
      (w.target_redacted?.toLowerCase().includes(needle) ?? false)
    )
  })

  const kindTabs: [PersistenceKind, string][] = [
    ['all', 'Tudo'],
    ['registry', 'Registro'],
    ['folder', 'Pastas Startup'],
    ['tasks', 'Tarefas'],
    ['wmi', 'WMI'],
  ]

  return (
    <div className="sentinel-overview" id="persistencia-panel" role="tabpanel" aria-labelledby="persistencia-tab">
      <p className="sn-callout" role="note">
        <strong>Explorador de persistência somente leitura.</strong> Combina pastas Startup, Registro (<code>Run</code>/<code>RunOnce</code>/<code>Winlogon</code>/<code>IFEO</code>), Agendador de Tarefas e assinaturas WMI <code>root\subscription</code>. Argumentos sensíveis são redigidos antes de exibir.
      </p>

      <section className="panel">
        <div className="sn-toolbar">
          <label className="sn-field">
            <span>Buscar persistência</span>
            <span className="sn-search">
              <Search size={16} aria-hidden="true" />
              <input
                type="search"
                placeholder="Nome, chave, caminho, tarefa ou WMI"
                value={query}
                onChange={e => setQuery(e.target.value)}
              />
            </span>
          </label>
          <div className="sn-segmented" role="group" aria-label="Filtrar origem da persistência">
            {kindTabs.map(([id, label]) => (
              <button type="button" key={id} aria-pressed={kind === id} onClick={() => setKind(id)}>
                {label}
              </button>
            ))}
          </div>
          <label className="sn-check-inline">
            <input type="checkbox" checked={attentionOnly} onChange={e => setAttentionOnly(e.target.checked)} />
            <span>Só não assinados / atenção</span>
          </label>
        </div>
      </section>

      {(kind === 'all' || kind === 'registry' || kind === 'folder') && (
        <section className="panel">
          <PanelTitle
            icon={<KeyRound size={18} />}
            title="Inicialização (Pastas Startup & Registro)"
            action={<span className="mono muted">{number(startup.length)} entrada(s)</span>}
          />
          {startup.length === 0 ? (
            <Empty title="Nenhuma entrada correspondente">Ajuste o filtro ou a busca acima.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="sn-table">
                <thead>
                  <tr>
                    <th scope="col">Origem</th>
                    <th scope="col">Nome</th>
                    <th scope="col">Alvo e argumentos</th>
                    <th scope="col">Assinatura</th>
                    <th scope="col">SHA-256</th>
                  </tr>
                </thead>
                <tbody>
                  {startup.slice(0, 80).map((entry, idx) => (
                    <tr key={`${entry.location}-${entry.name}-${idx}`}>
                      <td><Badge tone={entry.location.startsWith('reg:') ? 'info' : 'purple'}>{entry.location}</Badge></td>
                      <td><strong>{entry.name}</strong></td>
                      <td>
                        <code className="sn-path">{entry.target_path}</code>
                        {entry.arguments_redacted && <span className="mono muted sn-small"> {entry.arguments_redacted}</span>}
                      </td>
                      <td><Badge tone={signatureTone(entry.signature_status)}>{signatureLabel(entry.signature_status)}</Badge></td>
                      <td className="mono sn-small" title={entry.sha256}>{shortHash(entry.sha256)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {startup.length > 80 && <p className="sn-foot">Exibindo 80 de {startup.length} entradas. Use a busca para filtrar.</p>}
        </section>
      )}

      {(kind === 'all' || kind === 'tasks') && (
        <section className="panel">
          <PanelTitle
            title="Tarefas Agendadas (Schedule.Service)"
            action={<span className="mono muted">{number(tasks.length)} tarefa(s)</span>}
          />
          {tasks.length === 0 ? (
            <Empty title="Nenhuma tarefa exibida">Sem tarefas correspondentes ao filtro nesta sessão.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="sn-table">
                <thead>
                  <tr>
                    <th scope="col">Tarefa</th>
                    <th scope="col">Estado</th>
                    <th scope="col">Ação executável</th>
                    <th scope="col">Autor</th>
                    <th scope="col">Assinatura</th>
                  </tr>
                </thead>
                <tbody>
                  {tasks.slice(0, 80).map(task => (
                    <tr key={task.path}>
                      <td>
                        <strong>{task.name}</strong>
                        <code className="sn-path">{task.path}</code>
                      </td>
                      <td>
                        <Badge tone={task.enabled ? 'info' : 'neutral'}>{task.enabled ? task.state : 'desativada'}</Badge>
                        {task.hidden && <> <Badge tone="warning">oculta</Badge></>}
                      </td>
                      <td>
                        {task.action_path ? <>
                          <code className="sn-path">{task.action_path}</code>
                          {task.arguments_redacted && <span className="mono muted sn-small">{task.arguments_redacted}</span>}
                        </> : <span className="muted">Sem ação executável</span>}
                      </td>
                      <td className="sn-small">{task.author ?? '—'}</td>
                      <td>
                        {task.action_path
                          ? <Badge tone={signatureTone(task.signature_status)}>{signatureLabel(task.signature_status)}</Badge>
                          : <span className="muted">—</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {tasks.length > 80 && <p className="sn-foot">Exibindo 80 de {tasks.length} tarefas. Use a busca para refinar.</p>}
        </section>
      )}

      {(kind === 'all' || kind === 'wmi') && (
        <section className="panel">
          <PanelTitle
            title="Assinaturas de Eventos WMI (root\subscription)"
            action={<span className="mono muted">{number(wmi.length)} assinatura(s)</span>}
          />
          {wmi.length === 0 ? (
            <Empty title="Nenhuma assinatura WMI correspondente">Sem filtros ou consumidores WMI listados pelo filtro atual.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="sn-table">
                <thead>
                  <tr>
                    <th scope="col">Filtro</th>
                    <th scope="col">Consumidor</th>
                    <th scope="col">Alvo / Comando (redigido)</th>
                    <th scope="col">Vínculo</th>
                  </tr>
                </thead>
                <tbody>
                  {wmi.map((sub, idx) => (
                    <tr key={`${sub.filter_name}-${sub.consumer_name}-${idx}`}>
                      <td>
                        <strong>{sub.filter_name}</strong>
                        {sub.query_redacted && <code className="sn-path">{sub.query_redacted}</code>}
                      </td>
                      <td>
                        <strong>{sub.consumer_name}</strong>
                        <div><Badge tone="purple">{sub.consumer_kind}</Badge></div>
                      </td>
                      <td>{sub.target_redacted ? <code className="sn-path">{sub.target_redacted}</code> : <span className="muted">—</span>}</td>
                      <td><Badge tone={sub.binding_present ? 'info' : 'neutral'}>{sub.binding_present ? 'Ativo' : 'Sem binding'}</Badge></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  )
}

export function DriversPanel({ drivers }: { drivers: DriverRecord[] }) {
  const [query, setQuery] = useState('')
  const [stateFilter, setStateFilter] = useState<'all' | 'running' | 'outside'>('all')
  const needle = query.trim().toLowerCase()

  const filtered = drivers.filter(d => {
    if (stateFilter === 'running' && d.state !== 'running') return false
    if (stateFilter === 'outside') {
      const p = (d.image_path ?? '').toLowerCase()
      if (!p || p.includes('\\windows\\system32\\drivers\\')) return false
    }
    if (!needle) return true
    return (
      d.name.toLowerCase().includes(needle) ||
      d.display_name.toLowerCase().includes(needle) ||
      (d.image_path?.toLowerCase().includes(needle) ?? false)
    )
  })

  return (
    <section className="panel">
      <PanelTitle
        icon={<HardDrive size={18} />}
        title="Drivers do Windows (SCM SERVICE_DRIVER)"
        action={<span className="mono muted">{number(filtered.length)} de {number(drivers.length)}</span>}
      />
      <div className="sn-toolbar">
        <label className="sn-field">
          <span>Buscar driver</span>
          <span className="sn-search">
            <Search size={16} aria-hidden="true" />
            <input type="search" placeholder="Nome, descrição ou caminho .sys" value={query} onChange={e => setQuery(e.target.value)} />
          </span>
        </label>
        <div className="sn-segmented" role="group" aria-label="Filtrar drivers">
          <button type="button" aria-pressed={stateFilter === 'all'} onClick={() => setStateFilter('all')}>Todos</button>
          <button type="button" aria-pressed={stateFilter === 'running'} onClick={() => setStateFilter('running')}>Em execução</button>
          <button type="button" aria-pressed={stateFilter === 'outside'} onClick={() => setStateFilter('outside')}>Fora de System32</button>
        </div>
      </div>
      {filtered.length === 0 ? (
        <Empty title="Nenhum driver encontrado">Capture um snapshot no Windows ou ajuste o filtro.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="sn-table">
            <thead>
              <tr>
                <th scope="col">Driver</th>
                <th scope="col">Estado</th>
                <th scope="col">Caminho</th>
                <th scope="col">Assinatura</th>
              </tr>
            </thead>
            <tbody>
              {filtered.slice(0, 80).map(d => (
                <tr key={d.name}>
                  <td><strong>{d.name}</strong><div className="muted sn-small">{d.display_name}</div></td>
                  <td><Badge tone={d.state === 'running' ? 'success' : 'neutral'}>{d.state}</Badge></td>
                  <td><code className="sn-path">{d.image_path ?? '—'}</code></td>
                  <td>
                    {d.signature_status
                      ? <Badge tone={signatureTone(d.signature_status)}>{signatureLabel(d.signature_status)}{d.signer ? ` · ${d.signer}` : ''}</Badge>
                      : <span className="muted sn-small">Sob demanda</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {filtered.length > 80 && <p className="sn-foot">Exibindo 80 de {filtered.length} drivers. Use a busca para filtrar.</p>}
    </section>
  )
}
