import { Activity, AlertTriangle, ArrowRight, BarChart3, ChevronRight, Crosshair, FileCheck2, Files, FolderKanban, FolderOpen, Heart, History, PawPrint } from 'lucide-react'
import type { HistoryEntry } from '../../domain/contracts'
import { date, number } from '../../ui/format'
import { CoverageWaffleChart, WeekdayActivityChart } from '../../ui/PixelCharts'
import { CAT_PROFILES, DecorCat, EmptyCat, getCatProfile, HeroPortrait, LofiWindowScene, PixelMascot, type CatId, type MascotMood } from '../../ui/PixelMascot'
import { Banner, Empty, FileIcon, Loading, Metric, PanelTitle } from '../../ui/primitives'
import { StateBadge } from '../../ui/status-badges'

export function Dashboard({
  history,
  status,
  error,
  retry,
  scanHref,
  active,
  catId = 'momo',
  homeName = 'Cerberus',
  projectCount = 0,
}: {
  history: HistoryEntry[]
  status: string
  error?: string
  retry: () => void
  scanHref: string
  active: boolean
  catId?: CatId
  homeName?: string
  projectCount?: number
}) {
  const latest = history[0]
  const count = history.reduce((sum, item) => sum + item.count, 0)
  const attention = history.reduce((sum, item) => sum + item.attention, 0)
  const cat = getCatProfile(catId)
  const crew = [cat, ...CAT_PROFILES.filter(item => item.id !== cat.id)].slice(0, 3)
  const crewMood: { mood: MascotMood; label: string; tone: string }[] = [
    { mood: active ? 'scanning' : attention > 0 ? 'alert' : 'idle', label: active ? 'Analisando' : attention > 0 ? 'Revisando achados' : 'Acompanhando', tone: active ? 'warning' : 'success' },
    { mood: active ? 'guide' : 'idle', label: active ? 'Organizando evidências' : 'De olho', tone: 'success' },
    { mood: 'sleep', label: 'Em repouso', tone: 'neutral' },
  ]

  return <>
    <section className="panel hero" aria-labelledby="hero-title">
      <div className="hero-portrait"><HeroPortrait catId={cat.id} size={150} /></div>
      <div className="hero-copy">
        <span className="eyebrow"><PawPrint aria-hidden="true" /> Dashboard do {homeName}</span>
        <h1 id="hero-title" tabIndex={-1}>Bem-vindo(a) de volta, humano!</h1>
        <p>
          {active
            ? `${cat.name} está acompanhando uma análise agora.`
            : attention > 0
              ? `${cat.name} separou ${number(attention)} achados para você revisar.`
              : 'Seus projetos, análises e companheiros felinos em um só lugar.'} <span aria-hidden="true">^ω^ ♡</span>
        </p>
        <div className="hero-actions">
          <a href={scanHref} className="button primary"><Crosshair aria-hidden="true" />{active ? 'Acompanhar análise' : 'Nova análise'}<ArrowRight aria-hidden="true" /></a>
          <a href="#/projetos" className="button secondary"><FolderOpen aria-hidden="true" /> Abrir projeto…</a>
        </div>
      </div>
      <div className="hero-scene" aria-hidden="true"><LofiWindowScene /></div>
    </section>

    {status === 'error' && <Banner tone="danger" action={<button type="button" className="button secondary compact" onClick={retry}>Tentar novamente</button>}>{error}</Banner>}
    {status === 'pending' && !latest ? <section className="panel"><Loading label="Carregando histórico…" /></section> : (latest || status === 'ready') && <div className="metrics">
      <Metric icon={<FolderKanban />} tone="info" label="Projetos" value={number(projectCount)} detail="Alvos já analisados, agrupados" decor={<DecorCat kind="walk" size={70} />} />
      <Metric icon={<Files />} tone="purple" label="Objetos examinados" value={number(count)} detail="Inclui entradas de arquivos compactados" decor={<DecorCat kind="peek" size={64} />} />
      <Metric icon={<AlertTriangle />} tone="warning" label="Achados para investigar" value={number(attention)} detail="Ameaças identificadas e suspeitas" decor={<DecorCat kind="alert" size={58} />} />
    </div>}

    <div className="dash-row">
      <section className="panel recent">
        <PanelTitle title="Atividades recentes" icon={<History size={20} aria-hidden="true" />}
          action={<a className="text-button" href="#/projetos">Ver projetos <ChevronRight size={16} aria-hidden="true" /></a>} />
        {status === 'pending' && !latest ? <Loading label="Buscando análises…" /> : history.length === 0 ?
          <Empty icon={<EmptyCat kind={status === 'error' ? 'error' : 'empty'} />} title={status === 'error' ? 'Histórico indisponível' : 'Nenhuma análise por aqui'}>Suas análises encerradas aparecem aqui.</Empty> :
          <div className="history-list">
            {history.slice(0, 5).map(item => <a className="history-row" key={item.session.id} href={'#/resultado/' + item.session.id}>
              <span className="file-tile"><FileIcon format={item.session.title.endsWith('.zip') ? 'zip' : 'pe'} /></span>
              <span className="history-text"><strong>{item.session.title}</strong><small>{date(item.session.started)} · {number(item.count)} {item.count === 1 ? 'objeto' : 'objetos'}</small></span>
              <StateBadge value={item.session.state} /><ChevronRight size={18} aria-hidden="true" />
            </a>)}
          </div>}
      </section>
      <section className="panel coverage-card">
        <PanelTitle title="Cobertura da última análise" icon={<Activity size={20} aria-hidden="true" />} />
        {latest ? <div className="coverage-content">
          <p>{latest.session.title}</p>
          <div className="coverage-count"><strong>{number(latest.complete)}</strong><span> / {number(latest.count)} objetos com leitura completa</span></div>
          <CoverageWaffleChart summary={{ complete: latest.complete, count: latest.count }} />
          <a className="text-button coverage-link" href={'#/resultado/' + latest.session.id}>Ver detalhes da cobertura <ArrowRight size={17} aria-hidden="true" /></a>
          <span className="coverage-decor" aria-hidden="true"><DecorCat kind="nap" size={96} /></span>
        </div> : <Empty icon={<FileCheck2 />} title="Cobertura indisponível">Conclua uma análise para consultar o que foi examinado.</Empty>}
      </section>
    </div>

    <div className="dash-row">
      <section className="panel">
        <PanelTitle title="Companheiros ativos" icon={<Heart size={20} aria-hidden="true" />}
          action={<a className="text-button" href="#/companheiros">{crew.length} / {CAT_PROFILES.length} <ChevronRight size={16} aria-hidden="true" /></a>} />
        <ul className="crew">
          {crew.map((member, index) => <li key={member.id} className="crew-card">
            <span className="crew-frame"><PixelMascot catId={member.id} mood={crewMood[index].mood} size={89} decorative /></span>
            <strong>{member.name}</strong>
            <span className={'crew-status tone-' + crewMood[index].tone}><i aria-hidden="true" />{crewMood[index].label}</span>
          </li>)}
        </ul>
      </section>
      <section className="panel activity-card">
        <PanelTitle title="Atividade por dia" icon={<BarChart3 size={20} aria-hidden="true" />} />
        {history.length > 0 ? <div className="coverage-content"><WeekdayActivityChart history={history} /></div>
          : <Empty icon={<EmptyCat kind="loading" />} title="Sem atividade ainda">Os blocos aparecem conforme as análises terminam.</Empty>}
        <span className="activity-decor" aria-hidden="true"><DecorCat kind="yarn" size={84} /></span>
      </section>
    </div>
  </>
}
