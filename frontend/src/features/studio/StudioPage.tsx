import { useEffect, useRef, useState } from 'react'
import {
  Activity,
  ArrowLeft,
  ArrowUpRight,
  BookOpen,
  Boxes,
  ChartColumn,
  Cpu,
  FileText,
  GitBranch,
  Palette,
  ShieldCheck,
  SlidersHorizontal,
  Wrench,
} from 'lucide-react'
import {
  downloadText,
  loadWorkspace,
  mergeDocuments,
  withRealDocuments,
  packageText,
  readPackage,
  saveWorkspace,
  seedWorkspace,
  type Workspace,
} from '../../adapters/studio-demo'
import {
  dependencies,
  inspectPipeline,
  keyOf,
  profilePreview,
  readDocument,
  resolve,
  type Pipeline,
  type Revision,
  type StudioDocument,
} from '../../domain/studio'
import { Badge, Banner, Loading, Modal, PageHeading } from '../../ui/primitives'
import { ConfigFields } from './ConfigFields'
import { PipelineEditor } from './PipelineEditor'
import { ScientificPanel } from './ScientificPanel'
import { Identity, KnowledgeImport } from './StudioExtras'
import { BenchmarkCompare, ModelRegistry, ResourcePreview, RiskPreview } from './ResearchViews'
import { ManifestImport } from './ManifestImport'
import { AppearanceControls } from './AppearanceControls'
import { IndexPreview, ToolPreview } from './IntegrationPreviews'
import { ReportPreview, type ReportSource } from './ReportPreview'
import { BackupPanel } from './BackupPanel'
import { LedgerPanel } from './LedgerPanel'
import { ProfileModels } from './ProfileModels'
import { ExperimentComparison } from './ExperimentComparison'

const areas = [
  {
    kind: 'profile',
    name: 'Perfis',
    icon: SlidersHorizontal,
    task: 'Escolher e versionar configurações completas.',
    pending: 'Ativação e snapshots pelo núcleo Rust.',
  },
  {
    kind: 'model',
    name: 'Modelos',
    icon: Boxes,
    task: 'Inspecionar modelos, features e origem.',
    pending: 'Validação do booster, licença e carga no desktop.',
  },
  {
    kind: 'pipeline',
    name: 'Pipelines',
    icon: GitBranch,
    task: 'Conectar etapas e simular o percurso.',
    pending: 'Executor Rust, cache, cancelamento e telemetria por etapa.',
  },
  {
    kind: 'policy',
    name: 'Risco',
    icon: ShieldCheck,
    task: 'Explorar limiares e critérios de revisão.',
    pending: 'Calibração validada e política de fusão no núcleo.',
  },
  {
    kind: 'resources',
    name: 'Recursos',
    icon: Cpu,
    task: 'Definir limites de tempo, memória e CPU.',
    pending: 'Aplicação dos limites, VRAM, temperatura e consumo durante jogos.',
  },
  {
    kind: 'benchmark',
    name: 'Benchmarks',
    icon: ChartColumn,
    task: 'Comparar pontos de operação do Lab.',
    pending: 'Importação automática de runs e regressões de pipelines completos.',
  },
  {
    kind: 'knowledge',
    name: 'Fontes de conhecimento',
    icon: BookOpen,
    task: 'Registrar fontes autorizadas e índices.',
    pending: 'Indexador, grafo de fontes, embeddings e LLM local.',
  },
  {
    kind: 'tool',
    name: 'Ferramentas',
    icon: Wrench,
    task: 'Revisar adaptadores, formatos e permissões.',
    pending: 'Instalador, verificação de binário e execução contida.',
  },
  {
    kind: 'report',
    name: 'Relatórios',
    icon: FileText,
    task: 'Configurar seções e exportar uma prévia.',
    pending: 'Ligação com snapshots reais e exportadores especializados.',
  },
  {
    kind: 'theme',
    name: 'Aparência',
    icon: Palette,
    task: 'Experimentar paletas, densidade e tipografia.',
    pending: 'Pacotes de tema, sons e layouts completos do dashboard.',
  },
] as const
type Area = (typeof areas)[number]

function bundle(items: Revision[], root: StudioDocument) {
  const docs = new Map<string, StudioDocument>()
  function collect(doc: StudioDocument) {
    if (docs.has(keyOf(doc))) return
    docs.set(keyOf(doc), doc)
    for (const dep of dependencies(doc)) {
      const found = resolve(items, dep.pin, dep.kind)
      if (found) collect(found.doc)
    }
  }
  collect(root)
  return packageText([...docs.values()])
}

export function StudioPage({ section, source }: { section?: string; source: ReportSource }) {
  const [workspace, setWorkspace] = useState<Workspace>()
  const [error, setError] = useState('')
  useEffect(() => {
    let live = true
    loadWorkspace()
      .then(async (w) => {
        if (!source.catalog) return w
        const real = await source.catalog()
        const merged = await withRealDocuments(w, real.documents)
        const note = real.documents.length + ' documento(s) lido(s) dos modelos instalados e do manifesto de ferramentas.'
        const ignored = real.errors.length ? ' Ignorados: ' + real.errors.join(' · ') : ''
        return { ...merged, warning: [w.warning, note + ignored].filter(Boolean).join(' ') }
      })
      .then((w) => {
        if (live) setWorkspace(w)
      })
      .catch(() => {
        if (live) setError('Não foi possível abrir o catálogo de demonstração.')
      })
    return () => {
      live = false
    }
  }, [source])
  const area = areas.find((a) => a.kind === section)
  const active = workspace?.items.find((r) => keyOf(r.doc) === workspace.active)
  const activePreview = workspace && active ? profilePreview(workspace.items, active.doc) : null
  return (
    <div className="studio">
      <PageHeading
        title={area ? area.name : 'Cerberus Studio'}
        action={
          area && (
            <a className="button secondary compact" href="#/studio">
              <ArrowLeft size={16} /> Todos os Studios
            </a>
          )
        }
      >
        {area ? area.task : 'Configurações, componentes e medições da análise local.'}
      </PageHeading>
      {error && <Banner tone="danger">{error}</Banner>}
      {!workspace && !error && <Loading label="Abrindo catálogo local…" />}
      {workspace && (
        <>
          {workspace.warning && <Banner tone="warning">{workspace.warning}</Banner>}
          {area ? (
            <Editor
              key={area.kind}
              area={area}
              reportSource={source}
              workspace={workspace}
              commit={async (w) => setWorkspace(await saveWorkspace(w))}
            />
          ) : (
            <>
              <section className="panel studio-hero">
                <div>
                  <Badge tone="purple">Ambiente de demonstração</Badge>
                  <h2>{active?.doc.presentation.name ?? 'Perfil desconhecido'}</h2>
                  <p>Perfil selecionado no Studio · revisão {active?.doc.revision}</p>
                  <a className="button secondary compact" href="#/studio/profile">
                    Gerenciar perfis <ArrowUpRight size={16} />
                  </a>
                </div>
                {activePreview && (
                  <div className="studio-chain">
                    <h3>Composição do perfil</h3>
                    <ol>
                      {activePreview.selected.map((r, i) => (
                        <li key={i}>
                          {r.doc.presentation.name} <span className="mono">r{r.doc.revision}</span>
                        </li>
                      ))}
                    </ol>
                    <p>
                      Orçamento:{' '}
                      <strong className="mono">
                        {String(activePreview.selected.find((r) => r.doc.kind === 'resources')?.doc.spec.ram_mib ?? '—')} MiB
                      </strong>
                    </p>
                    {activePreview.issues.map((s, i) => (
                      <p key={i} className="studio-chain-issue">{s}</p>
                    ))}
                  </div>
                )}
              </section>
              <div className="studio-grid">
                {areas.map((a) => (
                  <a className="panel studio-tile" key={a.kind} href={'#/studio/' + a.kind}>
                    <a.icon aria-hidden="true" />
                    <div>
                      <h2>{a.name}</h2>
                      <p>{a.task}</p>
                    </div>
                    <ArrowUpRight aria-hidden="true" size={16} />
                  </a>
                ))}
              </div>
              <BackupPanel workspace={workspace} commit={async (w) => setWorkspace(await saveWorkspace(w))} />
            </>
          )}
        </>
      )}
    </div>
  )
}

function Editor({
  area,
  workspace,
  commit,
  reportSource,
}: {
  area: Area
  reportSource: ReportSource
  workspace: Workspace
  commit: (w: Workspace) => Promise<void>
}) {
  const choices = workspace.items.filter(
    (r) => r.doc.kind === area.kind || (area.kind === 'tool' && r.doc.kind === 'plugin'),
  )
  const [selected, setSelected] = useState(() => (area.kind === 'profile' ? workspace.active : keyOf(choices[0].doc)))
  const source = choices.find((r) => keyOf(r.doc) === selected) ?? choices[0]
  const [draft, setDraft] = useState<StudioDocument>(() => structuredClone(source.doc))
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [creating, setCreating] = useState(false)
  const file = useRef<HTMLInputElement>(null)
  const dirty = creating || JSON.stringify(draft) !== JSON.stringify(source.doc)
  const preview = area.kind === 'profile' ? profilePreview(workspace.items, draft) : null
  const activeProfile = workspace.items.find((r) => keyOf(r.doc) === workspace.active)?.doc
  const previous = confirm && activeProfile ? profilePreview(workspace.items, activeProfile).selected : []
  function pick(doc: StudioDocument) {
    setSelected(keyOf(doc))
    setDraft(structuredClone(doc))
    setCreating(false)
    setError('')
    setMessage('')
  }
  async function save() {
    setBusy(true)
    setError('')
    try {
      const rev = 1 + Math.max(0, ...choices.filter((r) => r.doc.id === draft.id).map((r) => r.doc.revision))
      const doc = readDocument({ ...draft, revision: rev })
      if (doc.kind === 'pipeline') {
        const check = inspectPipeline(doc.spec as unknown as Pipeline)
        if (typeof check === 'string') throw Error(check)
      }
      const items = await mergeDocuments(workspace.items, [doc])
      await commit({ ...workspace, items })
      pick(doc)
      setMessage('Revisão ' + rev + ' salva na demonstração.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Falha ao salvar.')
    } finally {
      setBusy(false)
    }
  }
  async function importFile(f: File) {
    setBusy(true)
    setError('')
    try {
      if (f.size > 1048576) throw Error('O pacote ultrapassa 1 MiB.')
      const docs = readPackage(await f.text())
      const root = docs.find((d) => d.kind === area.kind || (area.kind === 'tool' && d.kind === 'plugin'))
      if (!root) throw Error('O pacote não contém um documento desta área.')
      const items = await mergeDocuments(workspace.items, docs)
      await commit({ ...workspace, items })
      pick(root)
      setMessage('Importação concluída. A seleção ativa foi preservada.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Importação inválida.')
    } finally {
      setBusy(false)
    }
  }
  const setSpec = (spec: StudioDocument['spec']) => setDraft({ ...draft, spec })
  return (
    <>
      <div className="studio-notice">
        <Activity size={18} aria-hidden="true" />
        <div>
          <strong>Catálogo de demonstração</strong>
          <p>Edições ficam neste dispositivo. Integração pendente: {area.pending}</p>
        </div>
      </div>
      {['model', 'benchmark', 'policy'].includes(area.kind) && <ScientificPanel model={area.kind === 'model'} />}
      {['model', 'benchmark'].includes(area.kind) && <ExperimentComparison />}
      {area.kind === 'model' && (
        <>
          <ModelRegistry />
          <ManifestImport
            onImport={async (doc) => {
              const items = await mergeDocuments(workspace.items, [doc])
              await commit({ ...workspace, items })
              pick(doc)
            }}
          />
        </>
      )}
      {area.kind === 'benchmark' && (
        <>
          <LedgerPanel />
          <BenchmarkCompare />
        </>
      )}
      <section className="panel studio-card">
        <header>
          <Badge tone="purple">Rascunho local</Badge>
          <h2>{draft.presentation.name || 'Sem nome'}</h2>
        </header>
        <div className="studio-row">
          <label>
            Revisão do catálogo
            <select
              value={keyOf(source.doc)}
              onChange={(e) => pick(choices.find((r) => keyOf(r.doc) === e.target.value)!.doc)}
            >
              {choices.map((r) => (
                <option key={keyOf(r.doc)} value={keyOf(r.doc)}>
                  {r.doc.presentation.name} · r{r.doc.revision}
                  {workspace.active === keyOf(r.doc) ? ' · ativo na demo' : ''}
                </option>
              ))}
            </select>
          </label>
          <button
            disabled={busy}
            onClick={() => {
              setCreating(true)
              setDraft({
                ...structuredClone(draft),
                id: 'local-' + crypto.randomUUID(),
                revision: 1,
                presentation: { ...draft.presentation, name: 'Cópia de ' + draft.presentation.name },
              })
              setMessage('Nova identidade criada. Edite o nome e salve a primeira revisão.')
            }}
          >
            Duplicar
          </button>
          <button disabled={busy} onClick={() => file.current?.click()}>
            Importar pacote
          </button>
          <input
            ref={file}
            type="file"
            hidden
            accept=".json,application/json"
            onChange={(e) => {
              const f = e.target.files?.[0]
              e.target.value = ''
              if (f) void importFile(f)
            }}
          />
          <button
            disabled={dirty}
            onClick={() => downloadText(source.doc.id + '.json', bundle(workspace.items, source.doc))}
          >
            Exportar pacote
          </button>
        </div>
        <Identity doc={draft} change={(presentation) => setDraft({ ...draft, presentation })} />
        {area.kind === 'pipeline' ? (
          <PipelineEditor
            pipeline={draft.spec as unknown as Pipeline}
            items={workspace.items}
            change={(p) => setSpec({ ...p })}
          />
        ) : draft.kind === 'benchmark' ? (
          <fieldset disabled>
            <legend>Medição registrada</legend>
            <p>
              Para mudar a população, a configuração ou os resultados, importe uma nova medição. O nome e a aparência
              podem ser editados.
            </p>
            <ConfigFields doc={draft} items={workspace.items} change={setSpec} />
          </fieldset>
        ) : (
          <ConfigFields doc={draft} items={workspace.items} change={setSpec} />
        )}
        {area.kind === 'knowledge' && (
          <>
            <KnowledgeImport change={(patch) => setSpec({ ...draft.spec, ...patch })} />
            <IndexPreview doc={draft} />
          </>
        )}
        {area.kind === 'tool' && <ToolPreview key={keyOf(draft)} doc={draft} />}
        {area.kind === 'report' && <ReportPreview doc={draft} source={reportSource} />}
        {area.kind === 'resources' && <ResourcePreview />}
        {area.kind === 'policy' && (
          <RiskPreview
            low={Number(draft.spec.review_low)}
            high={Number(draft.spec.review_high)}
            calibrated={draft.spec.calibration === 'isotonic'}
          />
        )}
        {area.kind === 'theme' && <AppearanceControls doc={draft} />}
        {area.kind === 'profile' && (
          <ProfileModels
            doc={draft}
            workspace={workspace}
            commit={commit}
            select={(pipeline) => setSpec({ ...draft.spec, pipeline })}
          />
        )}
        {preview && (
          <div className="studio-sub">
            <h3>Componentes do perfil</h3>
            <ul>
              {preview.selected.map((r, i) => (
                <li key={i}>
                  {r.doc.presentation.name} · r{r.doc.revision}
                </li>
              ))}
            </ul>
            {preview.issues.map((s, i) => (
              <p key={i}>{s}</p>
            ))}
            <p>
              Orçamento do perfil:{' '}
              {String(preview.selected.find((r) => r.doc.kind === 'resources')?.doc.spec.ram_mib ?? '—')} MiB. Sem
              benchmark vinculado ao perfil.
            </p>
          </div>
        )}
        <div className="studio-actions">
          <button className="button primary" disabled={!dirty || busy} onClick={save}>
            Salvar revisão
          </button>
          {dirty && <button onClick={() => pick(source.doc)}>Descartar rascunho</button>}
          <button
            disabled={busy}
            onClick={async () => {
              const defaults = await seedWorkspace()
              const initial =
                defaults.items.find((r) => r.doc.kind === draft.kind && r.doc.id === draft.id) ??
                defaults.items.find((r) => r.doc.kind === draft.kind)
              if (initial) {
                setDraft({ ...structuredClone(initial.doc), id: draft.id, revision: draft.revision })
                setMessage('Padrões no rascunho. Salve para criar uma revisão.')
              }
            }}
          >
            Restaurar padrões no rascunho
          </button>
          {preview && (
            <button
              disabled={dirty || busy || Boolean(preview.issues.length) || workspace.active === keyOf(source.doc)}
              onClick={() => setConfirm(true)}
            >
              Ativar na demonstração
            </button>
          )}
        </div>
        {message && <p role="status">{message}</p>}
        {error && <Banner tone="danger">{error}</Banner>}
      </section>
      {confirm && (
        <Modal
          title="Alterar perfil da demonstração"
          cancelLabel="Voltar"
          confirmLabel="Ativar perfil"
          confirmTone="primary"
          close={() => setConfirm(false)}
          confirm={async () => {
            try {
              await commit({ ...workspace, active: keyOf(source.doc) })
              setMessage('Perfil ativo na demonstração. As análises do scanner usam sua própria configuração.')
            } catch (e) {
              setError(e instanceof Error ? e.message : 'Falha ao ativar.')
            } finally {
              setConfirm(false)
            }
          }}
        >
          <p>
            Perfil anterior: {workspace.items.find((r) => keyOf(r.doc) === workspace.active)?.doc.presentation.name}.
            Novo perfil: {source.doc.presentation.name} · r{source.doc.revision}.
          </p>
          <p>
            Entram:{' '}
            {preview?.selected
              .filter((r) => !previous.some((old) => old.pin.sha256 === r.pin.sha256))
              .map((r) => r.doc.presentation.name + ' r' + r.doc.revision)
              .join(', ') || 'nenhuma mudança'}
            .
          </p>
          <p>
            Saem:{' '}
            {previous
              .filter((r) => !preview?.selected.some((next) => next.pin.sha256 === r.pin.sha256))
              .map((r) => r.doc.presentation.name + ' r' + r.doc.revision)
              .join(', ') || 'nenhuma mudança'}
            .
          </p>
          <p>
            RAM proposta: {String(preview?.selected.find((r) => r.doc.kind === 'resources')?.doc.spec.ram_mib ?? '—')}{' '}
            MiB.
          </p>
          <p>Desempenho do novo perfil ainda não medido.</p>
        </Modal>
      )}
    </>
  )
}
