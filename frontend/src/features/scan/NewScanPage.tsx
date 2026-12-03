import { ArrowRight, Crosshair, FileBox, FileText, FolderOpen, ScanLine, SlidersHorizontal, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { examples } from '../../adapters/fixtures'
import type { Scenario } from '../../adapters/simulator'
import type { ScanOptions } from '../../adapters/tauri-scan'
import { fileName, profileLabels, type Profile } from '../../domain/contracts'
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

type Start = (selected: string[], scenario: Scenario) => Promise<void>
type Pick = (kind: 'files' | 'folders') => Promise<string[]>
/** Perfis oferecidos na janela; `personalizado` exige escolher ferramentas e fica na CLI. */
const desktopProfiles: Profile[] = ['rapido', 'inteligente', 'completo']
const profileHelp: Record<Profile, string> = {
  rapido: 'Hash, regras e modelos instalados. Nenhuma ferramenta externa.',
  inteligente: 'Ferramentas externas só onde a política vê um gatilho.',
  completo: 'Todas as ferramentas externas instaladas, em cada arquivo.',
  personalizado: 'Só as ferramentas escolhidas.',
}
export interface DesktopOptions { load: () => Promise<ScanOptions>; profile: Profile; setProfile: (profile: Profile) => void }

export function NewScan({ start, pickFiles, desktop }: { start: Start, pickFiles?: Pick, desktop?: DesktopOptions }) {
  return pickFiles ? <DesktopScan start={start} pickFiles={pickFiles} desktop={desktop} /> : <ExampleScan start={start} />
}

function ProfileChoice({ desktop }: { desktop: DesktopOptions }) {
  const [profile, setProfile] = useState(desktop.profile)
  const [options, setOptions] = useState<ScanOptions>()
  useEffect(() => { void desktop.load().then(setOptions).catch(() => setOptions(undefined)) }, [desktop])
  const ready = options?.tools.filter(tool => tool.state === 'ready') ?? []
  return <fieldset className="profile-choice">
    <legend>Perfil da análise</legend>
    {desktopProfiles.map(id => <label key={id}>
      <input type="radio" name="profile" value={id} checked={profile === id}
        onChange={() => { setProfile(id); desktop.setProfile(id) }} />
      <span><strong>{profileLabels[id]}</strong><small>{profileHelp[id]}</small></span>
    </label>)}
    {options && profile !== 'rapido' && !ready.length &&
      <Banner tone="warning">Nenhuma ferramenta externa instalada: as etapas delas aparecerão como indisponíveis.</Banner>}
    {options?.models_error && <Banner tone="danger">Modelo instalado inválido: {options.models_error}</Banner>}
    {options && <small>{options.models.length
      ? `Modelos instalados: ${options.models.map(m => `${m.domain} (${m.effect === 'decides' ? 'decide até suspeito em DLL .NET' : 'shadow'})`).join(', ')}.`
      : 'Nenhum modelo instalado (cerberus models install).'}</small>}
  </fieldset>
}

/** Aplicativo desktop (F4): arquivos reais escolhidos no diálogo do sistema e analisados pelo núcleo. */
function DesktopScan({ start, pickFiles, desktop }: { start: Start, pickFiles: Pick, desktop?: DesktopOptions }) {
  const [chosen, setChosen] = useState<string[]>([])
  const [folders, setFolders] = useState<string[]>([])
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')

  async function choose(kind: 'files' | 'folders') {
    setError('')
    try {
      const paths = await pickFiles(kind)
      if (kind === 'folders') setFolders([...new Set([...folders, ...paths])])
      if (paths.length) setChosen([...new Set([...chosen, ...paths])])
    } catch (error) { setError(error instanceof Error ? error.message : 'Não foi possível abrir a seleção de arquivos.') }
  }

  async function submit() {
    if (!chosen.length || pending) return
    setPending(true)
    setError('')
    try { await start(chosen, 'normal') }
    catch (error) { setError(error instanceof Error ? error.message : 'Não foi possível iniciar a análise.') }
    finally { setPending(false) }
  }

  return <>
    <PageHeading title="Nova análise">Escolha arquivos ou pastas de mods e instaladores do computador. Nada é executado: os bytes são lidos num processo isolado.</PageHeading>
    <form className="setup-panels" onSubmit={event => { event.preventDefault(); void submit() }}>
      <section className="panel sample-panel">
        <PanelTitle title="Arquivos do computador" icon={<FolderOpen size={20} aria-hidden="true" />} />
        <p>Pastas são abertas pelo núcleo, com subpastas, até 10.000 arquivos. Links e atalhos de pasta são ignorados.</p>
        <div className="pick-actions">
          <button className="button" type="button" disabled={pending} onClick={() => void choose('files')}>
            <FileText aria-hidden="true" />Escolher arquivos…
          </button>
          <button className="button" type="button" disabled={pending} onClick={() => void choose('folders')}>
            <FolderOpen aria-hidden="true" />Escolher pasta…
          </button>
          {chosen.length > 0 && <button className="button" type="button" disabled={pending} onClick={() => { setChosen([]); setFolders([]) }}>
            <X aria-hidden="true" />Limpar seleção
          </button>}
        </div>
        {desktop && <ProfileChoice desktop={desktop} />}
      </section>
      <section className="panel scope">
        <PanelTitle title="Escopo da análise" icon={<Crosshair size={20} aria-hidden="true" />} />
        <div className="scope-content">
          {chosen.length ? <ul>{chosen.map(path => <li key={path} title={path}>{folders.includes(path) ? <FolderOpen size={18} aria-label="Pasta" /> : <FileText size={18} aria-hidden="true" />} {fileName(path)}</li>)}</ul> :
            <Empty title="Seleção vazia">Escolha arquivos ou uma pasta para continuar.</Empty>}
          {error && <Banner tone="danger">{error}</Banner>}
          <button className="button primary" type="submit" disabled={!chosen.length || pending}><ScanLine />{pending ? 'Preparando análise…' : 'Iniciar análise'}<ArrowRight /></button>
          {pending && <span role="status" className="sr-only">Preparando análise</span>}
        </div>
      </section>
    </form>
  </>
}

function ExampleScan({ start }: { start: Start }) {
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
