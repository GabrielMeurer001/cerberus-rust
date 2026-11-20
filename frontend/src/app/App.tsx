import { ChevronRight, Lightbulb, Radio } from 'lucide-react'
import { lazy, Suspense, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react'
import { IndexedChatStore, MemoryChatStore } from '../adapters/chat-store'
import { KnowledgeSimulator } from '../adapters/knowledge-simulator'
import { TauriKnowledgePort } from '../adapters/tauri-knowledge'
import { TauriQuarantinePort } from '../adapters/tauri-quarantine'
import { LocalProjectStore } from '../adapters/project-store'
import { SentinelSimulator } from '../adapters/sentinel-simulator'
import { Simulator, type Scenario } from '../adapters/simulator'
import { isDesktop, TauriScanPort } from '../adapters/tauri-scan'
import { TauriSentinelPort } from '../adapters/tauri-sentinel'
import { isActive, type Profile } from '../domain/contracts'
import type { ChatFont } from '../domain/chat'
import type { AskScope } from '../domain/knowledge'
import { organize, type Project } from '../domain/projects'
import { CompanionsPage } from '../features/companions/CompanionsPage'
import { Dashboard } from '../features/dashboard/DashboardPage'
import type { Inspection } from '../features/graph/GraphPanel'
import { KnowledgePage } from '../features/knowledge/KnowledgePage'
import { ProjectsPage } from '../features/projects/ProjectsPage'
import { QuarantinePage } from '../features/quarantine/QuarantinePage'
import { Inspector, type InspectorData } from '../features/scan/InspectorDialog'
import { NewScan } from '../features/scan/NewScanPage'
import { ResultPage } from '../features/scan/ResultPage'
import { ScanPage } from '../features/scan/ScanPage'
import { Settings, type MotionSetting } from '../features/settings/SettingsPage'
import { readAppearance } from '../adapters/studio-appearance'
import { ChatController } from '../state/chat-controller'
import { ScanController } from '../state/scan-controller'
import { DecorCat, getCatProfile, isCatId, PixelEmblem, type CatId } from '../ui/PixelMascot'
import { ErrorBoundary } from '../ui/ErrorBoundary'
import { Badge, Empty, Loading, PageHeading } from '../ui/primitives'
import { navigation, navigationGroups, tips } from './navigation'

const StudioPage = lazy(() => import('../features/studio/StudioPage').then(module => ({ default: module.StudioPage })))
const SentinelPage = lazy(() => import('../features/sentinel/SentinelPage').then(module => ({ default: module.SentinelPage })))

const historyMode = new URLSearchParams(location.search).get('historico')
const projectStore = new LocalProjectStore()
const tipOfDay = tips[Math.floor(Date.now() / 86_400_000) % tips.length]
// No shell desktop (F4) a análise é real; no navegador continua o simulador do protótipo.
const desktop = isDesktop() ? new TauriScanPort() : undefined
const sentinelPort = isDesktop() ? new TauriSentinelPort() : new SentinelSimulator()
const desktopOptions = desktop && {
  load: () => desktop.options(),
  get profile() { return desktop.profile },
  setProfile: (profile: Profile) => { desktop.profile = profile },
}
const controller = new ScanController<Scenario>(desktop ?? new Simulator(historyMode === 'vazio' ? 'empty' : historyMode === 'erro' ? 'error' : 'seed'))
const chat = new ChatController(isDesktop() ? new TauriKnowledgePort() : new KnowledgeSimulator(), controller.port, new IndexedChatStore(), new MemoryChatStore())
const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)')
const motionKey = 'cerberus.motion'
const crtKey = 'cerberus.crt'
const catKey = 'cerberus.cat'
const homeNameKey = 'cerberus.homeName'
const chatFontKey = 'cerberus.chatFont'
const defaultHomeName = 'Cerberus'
const getRoute = () => window.location.hash.slice(2) || 'inicio'
const routeSubscription = (update: () => void) => {
  window.addEventListener('hashchange', update)
  return () => window.removeEventListener('hashchange', update)
}
const systemSubscription = (update: () => void) => {
  motionQuery.addEventListener('change', update)
  return () => motionQuery.removeEventListener('change', update)
}
const initialMotion = (): MotionSetting => {
  try {
    const value = localStorage.getItem(motionKey)
    return value === 'off' || value === 'reduced' ? value : 'system'
  } catch {
    return 'system'
  }
}
const quarantineKey = 'cerberus.quarantine.auto'
const quarantinePort = isDesktop() ? new TauriQuarantinePort() : undefined
// Desligada por padrão: só um "true" gravado pelo próprio usuário liga a quarentena automática.
const initialAutoQuarantine = () => {
  try {
    return localStorage.getItem(quarantineKey) === 'true'
  } catch {
    return false
  }
}
const initialCrt = () => {
  try {
    return localStorage.getItem(crtKey) === 'true'
  } catch {
    return false
  }
}
const initialCat = (): CatId => {
  try {
    const value = localStorage.getItem(catKey) ?? ''
    return isCatId(value) ? value : 'momo'
  } catch {
    return 'momo'
  }
}
const initialHomeName = () => {
  try {
    const value = localStorage.getItem(homeNameKey)
    return value && value.trim() ? value.slice(0, 36) : defaultHomeName
  } catch {
    return defaultHomeName
  }
}
const initialChatFont = (): ChatFont => {
  try {
    return localStorage.getItem(chatFontKey) === 'pixel' ? 'pixel' : 'normal'
  } catch {
    return 'normal'
  }
}

export function App() {
  const route = useSyncExternalStore(routeSubscription, getRoute)
  const systemReduced = useSyncExternalStore(systemSubscription, () => motionQuery.matches)
  const view = useSyncExternalStore(controller.subscribe, controller.getView)
  // Estável entre renders: o Studio recarrega catálogo e relatório só quando o histórico muda.
  const studioSource = useMemo(() => ({
    history: view.history, port: controller.port, desktop: Boolean(desktop),
    redacted: desktop && ((id: string) => desktop.redactedReport(id)),
    catalog: desktop && (() => desktop.studioCatalog()),
  }), [view.history])
  const [setting, setSetting] = useState(initialMotion)
  const [appearance, setAppearance] = useState(readAppearance)
  useEffect(() => {
    const update = () => setAppearance(readAppearance())
    window.addEventListener('studio-appearance', update)
    return () => window.removeEventListener('studio-appearance', update)
  }, [])
  const [crt, setCrt] = useState(initialCrt)
  const [autoQuarantine, setAutoQuarantine] = useState(initialAutoQuarantine)
  useEffect(() => { if (desktop) desktop.autoQuarantine = autoQuarantine }, [autoQuarantine])
  const [catId, setCatId] = useState<CatId>(initialCat)
  const [homeName, setHomeName] = useState(initialHomeName)
  const [chatFont, setChatFont] = useState(initialChatFont)
  const [chatFontTemporary, setChatFontTemporary] = useState(false)
  const [settingStatus, setSettingStatus] = useState('')
  const [hidden, setHidden] = useState(document.hidden)
  const [inspector, setInspector] = useState<InspectorData>()
  const [projects, setProjects] = useState<Project[]>(() => projectStore.load())
  const origin = useRef<HTMLElement | null>(null)
  const main = useRef<HTMLElement>(null)
  const lastRoute = useRef(route)
  const [section, id] = route.split('/')
  const session = view.current
  const active = Boolean(session && isActive(session))
  const scanHref = active ? '#/sessao/' + session?.id : '#/varreduras'
  const pageLabel = navigation.find(item => item.key === section)?.label ??
    (section === 'resultado' ? 'Resultado' : section === 'sessao' ? 'Análise em andamento' : 'Página indisponível')
  const projectGroups = organize(projects, view.history)
  const effectiveMotion = setting === 'system' ? systemReduced ? 'reduced' : 'full' : setting

  useEffect(() => {
    void controller.loadHistory()
    const visibility = () => {
      controller.setHidden(document.hidden)
      setHidden(document.hidden)
    }
    document.addEventListener('visibilitychange', visibility)
    return () => document.removeEventListener('visibilitychange', visibility)
  }, [])

  useEffect(() => {
    if (lastRoute.current === route) return
    lastRoute.current = route
    setInspector(undefined)
    main.current?.querySelector('h1')?.focus({ preventScroll: true })
    window.scrollTo(0, 0)
  }, [route])

  function changeMotion(value: MotionSetting) {
    setSetting(value)
    try {
      localStorage.setItem(motionKey, value)
      setSettingStatus('Preferência salva.')
    } catch {
      setSettingStatus('Preferência aplicada durante esta sessão. O armazenamento local está indisponível.')
    }
  }

  function changeAutoQuarantine(next: boolean) {
    setAutoQuarantine(next)
    if (desktop) desktop.autoQuarantine = next
    try {
      localStorage.setItem(quarantineKey, String(next))
    } catch {
      // ignora erro de armazenamento local
    }
  }

  function toggleCrt(next: boolean) {
    setCrt(next)
    try {
      localStorage.setItem(crtKey, String(next))
    } catch {
      // ignora erro de armazenamento local
    }
  }

  function changeCat(next: CatId) {
    setCatId(next)
    try {
      localStorage.setItem(catKey, next)
    } catch {
      // ignora erro de armazenamento local
    }
  }

  function changeHomeName(next: string) {
    const limited = next.slice(0, 36)
    setHomeName(limited)
    try {
      localStorage.setItem(homeNameKey, limited)
    } catch {
      // ignora erro de armazenamento local
    }
  }

  function changeChatFont(next: ChatFont) {
    setChatFont(next)
    try {
      localStorage.setItem(chatFontKey, next)
      setChatFontTemporary(false)
    } catch {
      setChatFontTemporary(true)
    }
  }

  function updateProjects(next: Project[]) {
    setProjects(next)
    projectStore.save(next)
  }

  function inspect(
    selection: Inspection,
    data: InspectorData['data'],
    showGraph?: InspectorData['showGraph'],
    sessionId?: string,
  ) {
    origin.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    setInspector({ selection, data, showGraph, sessionId })
  }

  function closeInspector(restore = true) {
    setInspector(undefined)
    if (restore) requestAnimationFrame(() => {
      const target = origin.current
      if (target?.isConnected) target.focus({ preventScroll: true })
      else main.current?.querySelector('h1')?.focus({ preventScroll: true })
    })
  }

  function askInKnowledge(sessionId: string, scope: AskScope) {
    chat.start({ sessionId, subjectId: scope.subject.subject_id })
    window.location.hash = '/knowledge'
  }

  async function start(selected: string[], scenario: Scenario) {
    const scanId = await controller.start(selected, scenario)
    window.location.hash = '/sessao/' + scanId
  }

  const activeCat = getCatProfile(catId)
  const displayHomeName = homeName.trim() || defaultHomeName

  function page() {
    if (section === 'inicio') return <Dashboard history={view.history} status={view.historyStatus} error={view.historyError}
      retry={() => void controller.loadHistory()} scanHref={scanHref} active={active} catId={catId} homeName={displayHomeName}
      projectCount={projectGroups.length} />
    if (section === 'projetos') return <ProjectsPage groups={projectGroups} projects={projects} update={updateProjects}
      storageAvailable={projectStore.available} openId={id ? decodeURIComponent(id) : undefined} status={view.historyStatus} />
    if (section === 'companheiros') return <CompanionsPage catId={catId} onSelectCat={changeCat} active={active} />
    if ((section === 'varreduras' && active || section === 'sessao' && id === session?.id) && session) {
      return <ScanPage key={session.id} session={session} data={view.data} sync={view.sync} syncError={view.syncError}
        animateBatch={view.renderSource === 'delta'} retry={() => void controller.resync()} cancel={() => controller.port.cancel(session.id)} inspect={inspect} />
    }
    if (section === 'varreduras') return <NewScan start={start} pickFiles={desktop && (kind => desktop.pickFiles(kind))} desktop={desktopOptions} />
    if (section === 'resultado' && id) return <ResultPage key={id} id={id} port={controller.port} inspect={inspect} desktop={Boolean(desktop)} />
    if (section === 'quarentena') return <QuarantinePage port={quarantinePort} autoEnabled={autoQuarantine} />
    if (section === 'sentinel') return <Suspense fallback={<Loading label="Abrindo Sentinel…" />}><SentinelPage port={sentinelPort} desktop={Boolean(desktop)} /></Suspense>
    if (section === 'studio') return <Suspense fallback={<Loading label="Abrindo Studio…" />}><StudioPage section={id} source={studioSource} /></Suspense>
    if (section === 'knowledge') return <KnowledgePage
      history={view.history}
      currentPacket={view.data}
      chat={chat}
      font={chatFont}
      catId={catId}
    />
    if (section === 'configuracoes') return <Settings
      value={setting}
      change={changeMotion}
      status={settingStatus}
      crt={crt}
      toggleCrt={toggleCrt}
      homeName={homeName}
      onChangeHomeName={changeHomeName}
      defaultHomeName={defaultHomeName}
      chatFont={chatFont}
      onChangeChatFont={changeChatFont}
      chatFontTemporary={chatFontTemporary}
      quarantine={desktop && { enabled: autoQuarantine, change: changeAutoQuarantine }}
      localData={desktop && { findHash: sha => desktop.findHash(sha), clear: async () => {
        const removed = await desktop.clearHistory()
        void controller.loadHistory()
        return removed
      } }}
    />
    return <><PageHeading title="Página indisponível" /><section className="panel"><Empty title="Destino indisponível"
      action={<a className="button secondary compact" href="#/inicio">Voltar ao Dashboard</a>}>As sessões desta demonstração existem durante a visita atual.</Empty></section></>
  }

  return <div className="app" data-motion={effectiveMotion} data-hidden={hidden} data-crt={crt}
    data-palette={appearance.palette} data-density={appearance.density} data-font={appearance.font}
    data-dash-layout={appearance.layout} data-chart-style={appearance.charts}>
    <a href="#conteudo" className="skip-link" onClick={event => { event.preventDefault(); main.current?.focus() }}>Ir ao conteúdo</a>
    <aside className="sidebar">
      <a href="#/inicio" className="brand" aria-label={`${displayHomeName}, Dashboard`}>
        <span className="brand-mark"><PixelEmblem size={46} /></span>
        <span>{displayHomeName}<small>Seu analista felino</small></span>
      </a>
      <nav aria-label="Navegação principal">
        {navigationGroups.map(group => <div className="nav-group" key={group.label}>
          <span className="nav-group-label" aria-hidden="true">{group.label}</span>
          <ul aria-label={group.label}>
            {group.items.map(({ key, href, label, icon: Icon }) => {
              const current = key === section || key === 'varreduras' && (section === 'sessao' || section === 'resultado')
              return <li key={key}><a href={key === 'varreduras' ? scanHref : href} aria-current={current ? 'page' : undefined}
                title={label}><Icon size={20} aria-hidden="true" /><span>{label}</span></a></li>
            })}
          </ul>
        </div>)}
      </nav>
      <div className="sidebar-status" data-active={Boolean(active && session)} aria-live="polite">
        <span className="sidebar-status-label">Estado</span>
        <span className="sidebar-status-text">{active && session ? 'Analisando ' + session.title +
          (session.total === null ? '' : ' · ' + session.examined + ' de ' + session.total) : 'Nada em análise'}</span>
      </div>
      <div className="sidebar-footer">
        <label className="lofi-toggle"><input type="checkbox" checked={crt} onChange={event => toggleCrt(event.target.checked)} /><span>Modo lo-fi</span></label>
        <span className="sidebar-version"><span className="local-dot" aria-hidden="true" />Offline · {activeCat.name} · v0.2.0</span>
      </div>
    </aside>
    <div className="workspace" data-section={section}>
      <header className="topbar">
        <div className="breadcrumb"><span>{displayHomeName}</span><ChevronRight size={16} aria-hidden="true" /><span>{pageLabel}</span></div>
        <div className="topbar-status">
          {active && <a href={scanHref} className="active-link"><Radio size={18} aria-hidden="true" /> Sessão em andamento</a>}
          <Badge tone="info">{section === 'studio' ? 'Studio local · fontes identificadas' : desktop ? 'Tudo local e real' : 'Dados simulados'}</Badge>
        </div>
      </header>
      <main ref={main} id="conteudo" tabIndex={-1}>
        <div className={section === 'knowledge' ? 'page page-full' : section === 'configuracoes' ? 'page page-settings' : 'page'}
          key={route}><ErrorBoundary>{page()}</ErrorBoundary></div>
      </main>
      {section !== 'knowledge' && section !== 'configuracoes' && <footer className="tip-bar">
        <Lightbulb size={18} aria-hidden="true" />
        <p><strong>Dica do dia:</strong> {tipOfDay}</p>
        {section !== 'studio' && <span className="tip-cat" aria-hidden="true"><DecorCat kind="walk" size={64} /></span>}
      </footer>}
    </div>
    {inspector && <Inspector value={inspector} close={closeInspector} askInKnowledge={askInKnowledge} key={inspector.selection.subjectId + ':' + inspector.selection.evidenceId} />}
  </div>
}
