import { ArrowRight, Crosshair, FileBox, ScanLine, SlidersHorizontal } from 'lucide-react'
import { useState } from 'react'
import { examples } from '../../adapters/fixtures'
import type { Scenario } from '../../adapters/simulator'
import { Banner, Empty, FileIcon, PageHeading, PanelTitle } from '../../ui/primitives'

const scenarios: { id: Scenario; label: string }[] = [
  { id: 'normal', label: 'Padrão' },
  { id: 'gap', label: 'Lacuna de eventos' },
  { id: 'snapshot-error', label: 'Lacuna e falha de recuperação' },
  { id: 'failure', label: 'Falha durante a análise' },
  { id: 'incompatible', label: 'Versão de relatório incompatível' },
  { id: 'start-error', label: 'Falha ao iniciar' },
  { id: 'burst', label: 'Carga de 1.000 arquivos' },
]

export function NewScan({ start }: { start: (selected: string[], scenario: Scenario) => Promise<void> }) {
  const [selected, setSelected] = useState<string[]>([])
  const [scenario, setScenario] = useState<Scenario>('normal')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const scope = examples.filter(item => selected.includes(item.id))

  async function submit() {
    if (!selected.length || pending) return
    setPending(true)
    setError('')
    try { await start(scope.map(item => item.id), scenario) }
    catch (error) { setError(error instanceof Error ? error.message : 'Não foi possível preparar a análise.') }
    finally { setPending(false) }
  }

  return <>
    <PageHeading title="Nova análise">Selecione exemplos e revise o escopo antes de iniciar.</PageHeading>
    <form className="setup-panels" onSubmit={event => { event.preventDefault(); void submit() }}>
      <section className="panel sample-panel">
        <PanelTitle title="Exemplos disponíveis" icon={<FileBox size={20} aria-hidden="true" />} />
        <fieldset disabled={pending}>
          <legend className="sr-only">Selecione os exemplos da análise</legend>
          {examples.map(item => <label className="sample" key={item.id}>
            <input type="checkbox" checked={selected.includes(item.id)} onChange={event => {
              setError('')
              setSelected(event.target.checked ? [...selected, item.id] : selected.filter(id => id !== item.id))
            }} />
            <span className="file-tile"><FileIcon format={item.id === 'installer' ? 'pe' : 'zip'} /></span>
            <span><strong>{item.title}</strong><small>{item.name} · {item.type}</small><span className="sample-description">{item.description}</span></span>
            <span className="sample-size mono">{item.size}</span>
          </label>)}
        </fieldset>
        <details className="scenario"><summary><SlidersHorizontal size={18} aria-hidden="true" /> Cenários de demonstração</summary>
          <label>Cenário de demonstração<select disabled={pending} value={scenario} onChange={event => { setScenario(event.target.value as Scenario); setError('') }}>
            {scenarios.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
          </select></label>
        </details>
      </section>
      <section className="panel scope">
        <PanelTitle title="Escopo da análise" icon={<Crosshair size={20} aria-hidden="true" />} />
        <div className="scope-content">
          {scope.length ? <ul>{scope.map(item => <li key={item.id}><FileIcon format={item.id === 'installer' ? 'pe' : 'zip'} /> {item.name}</li>)}</ul> :
            <Empty title="Seleção vazia">Escolha pelo menos um exemplo para continuar.</Empty>}
          {scenario === 'burst' && <p>Este cenário usa 1.000 arquivos sintéticos e 400 nós. A seleção apenas confirma o início.</p>}
          {error && <Banner tone="danger">{error}</Banner>}
          <button className="button primary" type="submit" disabled={!selected.length || pending}><ScanLine />{pending ? 'Preparando análise…' : 'Iniciar análise'}<ArrowRight /></button>
          {pending && <span role="status" className="sr-only">Preparando análise</span>}
        </div>
      </section>
    </form>
  </>
}
