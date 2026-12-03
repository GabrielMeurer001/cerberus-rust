import { ArrowLeft, ChevronRight, Crosshair, FolderKanban, FolderPlus, Pencil, Save, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { AUTO_PREFIX, createProject, moveSession, NAME_LIMIT, removeProject, renameProject, type Project, type ProjectGroup } from '../../domain/projects'
import { date, number } from '../../ui/format'
import { EmptyCat } from '../../ui/PixelMascot'
import { Badge, Banner, Empty, FileIcon, Loading, Modal, PageHeading, PanelTitle } from '../../ui/primitives'
import { StateBadge } from '../../ui/status-badges'

const newId = () => 'p-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6)
const projectHref = (id: string) => '#/projetos/' + encodeURIComponent(id)
const totals = (group: ProjectGroup) => ({
  objects: group.entries.reduce((sum, entry) => sum + entry.count, 0),
  attention: group.entries.reduce((sum, entry) => sum + entry.attention, 0),
})

export function ProjectsPage({ groups, projects, update, storageAvailable, openId, status }: {
  groups: ProjectGroup[]
  projects: Project[]
  update: (next: Project[]) => void
  storageAvailable: boolean
  openId?: string
  status: string
}) {
  const [creating, setCreating] = useState(false)
  const open = openId ? groups.find(group => group.id === openId) : undefined
  if (openId) return open
    ? <ProjectDetail key={open.id} group={open} groups={groups} projects={projects} update={update} />
    : <><PageHeading title="Projeto indisponível" /><section className="panel"><Empty icon={<EmptyCat kind="error" />} title="Esse projeto não existe mais"
      action={<a className="button secondary compact" href="#/projetos">Voltar aos projetos</a>}>Ele pode ter sido desfeito ou as análises desta visita expiraram.</Empty></section></>

  return <>
    <PageHeading title="Projetos" action={<button type="button" className="button primary" onClick={() => setCreating(true)}><FolderPlus aria-hidden="true" /> Novo projeto</button>}>
      Tudo o que já passou pela análise, agrupado. Reanalisar o mesmo alvo junta as versões; crie projetos para agrupar do seu jeito.
    </PageHeading>
    {!storageAvailable && <Banner tone="warning">O armazenamento local está indisponível: a organização vale só nesta visita.</Banner>}
    {status === 'pending' && groups.length === 0 ? <section className="panel"><Loading label="Carregando análises…" /></section>
      : groups.length === 0 ? <section className="panel"><Empty icon={<EmptyCat kind="empty" />} title="Nenhum projeto ainda"
        action={<a className="button primary compact" href="#/varreduras"><Crosshair aria-hidden="true" /> Fazer a primeira análise</a>}>Os projetos aparecem quando uma análise termina.</Empty></section>
      : <ul className="project-grid">
        {groups.map(group => {
          const latest = group.entries[0]
          const { objects, attention } = totals(group)
          const coverage = latest && latest.count ? latest.complete / latest.count : 0
          return <li key={group.id}><a className="panel project-card" href={projectHref(group.id)}>
            <span className="project-card-head">
              <span className="file-tile"><FolderKanban aria-hidden="true" /></span>
              <span className="project-card-title"><strong>{group.name}</strong>
                <small>{group.entries.length} {group.entries.length === 1 ? 'análise' : 'análises'} · {group.manual ? 'projeto seu' : 'agrupado por alvo'}</small></span>
              <ChevronRight size={18} aria-hidden="true" />
            </span>
            {latest ? <>
              <span className="project-card-meta"><span>Última: {date(latest.session.started)}</span><StateBadge value={latest.session.state} /></span>
              <span className="project-card-stats"><span><b>{number(objects)}</b> objetos</span><span className={attention ? 'is-warn' : ''}><b>{number(attention)}</b> achados</span></span>
              <span className="project-coverage" aria-label={`Cobertura da última análise: ${Math.round(coverage * 100)}%`}>
                {Array.from({ length: 12 }, (_, i) => <i key={i} className={i < Math.round(coverage * 12) ? 'tone-success' : 'tone-warning'} />)}
              </span>
            </> : <span className="project-card-meta muted">Sem análises. Mova análises para cá pelo detalhe de outro projeto.</span>}
          </a></li>
        })}
      </ul>}
    {creating && <NameDialog title="Novo projeto" confirmLabel="Criar projeto" initial="" close={() => setCreating(false)}
      save={name => { update(createProject(projects, name, [], newId(), Date.now())); setCreating(false) }} />}
  </>
}

function ProjectDetail({ group, groups, projects, update }: { group: ProjectGroup; groups: ProjectGroup[]; projects: Project[]; update: (next: Project[]) => void }) {
  const [renaming, setRenaming] = useState(false)
  const [removing, setRemoving] = useState(false)
  const { objects, attention } = totals(group)
  const targets = groups.filter(item => item.id !== group.id)

  function rename(name: string) {
    if (group.manual) update(renameProject(projects, group.id, name))
    else {
      const id = newId()
      update(createProject(projects, name, group.entries.map(entry => entry.session.id), id, Date.now()))
      window.location.hash = '/projetos/' + encodeURIComponent(id)
    }
    setRenaming(false)
  }

  return <>
    <a className="text-button back-link" href="#/projetos"><ArrowLeft size={16} aria-hidden="true" /> Todos os projetos</a>
    <PageHeading title={group.name} action={<div className="heading-actions">
      <button type="button" className="button secondary compact" onClick={() => setRenaming(true)}>
        {group.manual ? <><Pencil aria-hidden="true" /> Renomear</> : <><Save aria-hidden="true" /> Salvar como projeto</>}
      </button>
      {group.manual && <button type="button" className="button danger compact" onClick={() => setRemoving(true)}><Trash2 aria-hidden="true" /> Desfazer projeto</button>}
      <a className="button primary compact" href="#/varreduras"><Crosshair aria-hidden="true" /> Analisar de novo</a>
    </div>}>
      {group.manual ? 'Projeto criado por você.' : 'Agrupado automaticamente: todas as análises deste alvo.'} {number(objects)} objetos examinados, {number(attention)} achados.
    </PageHeading>
    <section className="panel">
      <PanelTitle title="Linha do tempo" icon={<FolderKanban size={20} aria-hidden="true" />} action={<Badge tone="neutral">{group.entries.length} {group.entries.length === 1 ? 'análise' : 'análises'}</Badge>} />
      {group.entries.length === 0 ? <Empty icon={<EmptyCat kind="empty" />} title="Projeto vazio">Abra outro projeto e use “Mover para” para trazer análises.</Empty> :
        <ol className="timeline">
          {group.entries.map(entry => <li key={entry.session.id} className="timeline-row">
            <span className="file-tile"><FileIcon format={entry.session.title.endsWith('.zip') ? 'zip' : 'pe'} /></span>
            <a className="history-text" href={'#/resultado/' + entry.session.id}><strong>{entry.session.title}</strong>
              <small>{date(entry.session.started)} · {number(entry.count)} {entry.count === 1 ? 'objeto' : 'objetos'} · {number(entry.complete)} com leitura completa · {number(entry.attention)} achados</small></a>
            <StateBadge value={entry.session.state} />
            <label className="move-select"><span className="sr-only">Mover {entry.session.title} para</span>
              <select value="" onChange={event => {
                const target = event.target.value
                if (!target) return
                update(moveSession(projects, entry.session.id, target))
                // um agrupamento por alvo some quando perde a última análise: acompanha a análise até o destino
                if (!group.manual && group.entries.length === 1) window.location.hash = '/projetos/' + encodeURIComponent(target)
              }}>
                <option value="">Mover para…</option>
                {targets.map(target => <option key={target.id} value={target.id}>{target.id.startsWith(AUTO_PREFIX) ? `${target.name} (por alvo)` : target.name}</option>)}
                {group.manual && !targets.some(target => target.id === AUTO_PREFIX + entry.session.title) &&
                  <option value={AUTO_PREFIX + entry.session.title}>Tirar deste projeto</option>}
              </select>
            </label>
          </li>)}
        </ol>}
    </section>
    {renaming && <NameDialog title={group.manual ? 'Renomear projeto' : 'Salvar como projeto'} confirmLabel="Salvar" initial={group.name}
      close={() => setRenaming(false)} save={rename} />}
    {removing && <Modal title="Desfazer projeto?" cancelLabel="Manter projeto" confirmLabel="Desfazer projeto" close={() => setRemoving(false)}
      confirm={() => { update(removeProject(projects, group.id)); window.location.hash = '/projetos' }}>
      <p>As análises de “{group.name}” <strong>não são apagadas</strong>: voltam a ser agrupadas pelo alvo.</p>
    </Modal>}
  </>
}

function NameDialog({ title, confirmLabel, initial, close, save }: { title: string; confirmLabel: string; initial: string; close: () => void; save: (name: string) => void }) {
  const [name, setName] = useState(initial)
  return <Modal title={title} cancelLabel="Cancelar" confirmLabel={confirmLabel} confirmTone="primary" close={close}
    confirm={() => name.trim() && save(name)}>
    <label className="home-name-field"><span>Nome do projeto</span>
      <input type="text" value={name} maxLength={NAME_LIMIT} onChange={event => setName(event.target.value)}
        onKeyDown={event => { if (event.key === 'Enter' && name.trim()) save(name) }} /></label>
  </Modal>
}
