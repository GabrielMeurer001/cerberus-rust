import type { HistoryEntry } from './contracts'

/** Agrupamento de análises criado pela pessoa. Só organiza a apresentação; não altera sessões nem resultados. */
export interface Project {
  id: string
  name: string
  sessionIds: string[]
  created: number
}

export interface ProjectPort {
  load(): Project[]
  save(projects: Project[]): void
}

/** Projeto como a tela vê: manual (salvo) ou automático (mesmo alvo analisado mais de uma vez). */
export interface ProjectGroup {
  id: string
  name: string
  manual: boolean
  entries: HistoryEntry[]
}

export const AUTO_PREFIX = 'auto:'
export const NAME_LIMIT = 48

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null

/** Valida o JSON salvo; qualquer item malformado é descartado em vez de quebrar a tela. */
export function parseProjects(value: unknown): Project[] {
  if (!Array.isArray(value)) return []
  const seen = new Set<string>()
  const projects: Project[] = []
  for (const item of value) {
    if (!isRecord(item)) continue
    const { id, name, sessionIds, created } = item
    if (typeof id !== 'string' || !id || id.startsWith(AUTO_PREFIX) || seen.has(id)) continue
    if (typeof name !== 'string' || !name.trim()) continue
    if (!Array.isArray(sessionIds) || !sessionIds.every(sid => typeof sid === 'string')) continue
    if (typeof created !== 'number' || !Number.isFinite(created)) continue
    seen.add(id)
    projects.push({ id, name: name.slice(0, NAME_LIMIT), sessionIds: [...new Set(sessionIds as string[])], created })
  }
  return projects
}

/** Manuais primeiro pela posse explícita; o resto agrupa por alvo. Ordem: análise mais recente primeiro. */
export function organize(projects: Project[], history: HistoryEntry[]): ProjectGroup[] {
  const byId = new Map(history.map(entry => [entry.session.id, entry]))
  const claimed = new Set<string>()
  const groups: ProjectGroup[] = projects.map(project => {
    const entries = project.sessionIds.flatMap(id => {
      const entry = byId.get(id)
      if (!entry || claimed.has(id)) return []
      claimed.add(id)
      return [entry]
    })
    return { id: project.id, name: project.name, manual: true, entries }
  })
  const auto = new Map<string, ProjectGroup>()
  for (const entry of history) {
    if (claimed.has(entry.session.id)) continue
    const title = entry.session.title
    const group = auto.get(title) ?? { id: AUTO_PREFIX + title, name: title, manual: false, entries: [] }
    group.entries.push(entry)
    auto.set(title, group)
  }
  const latest = (group: ProjectGroup) => Math.max(0, ...group.entries.map(entry => entry.session.started))
  for (const group of [...groups, ...auto.values()]) group.entries.sort((a, b) => b.session.started - a.session.started)
  return [...groups, ...auto.values()].sort((a, b) => latest(b) - latest(a))
}

const withoutSession = (projects: Project[], sessionId: string) =>
  projects.map(project => ({ ...project, sessionIds: project.sessionIds.filter(id => id !== sessionId) }))

export function createProject(projects: Project[], name: string, sessionIds: string[], id: string, now: number): Project[] {
  const clean = name.trim().slice(0, NAME_LIMIT)
  if (!clean) return projects
  let next = projects
  for (const sid of sessionIds) next = withoutSession(next, sid)
  return [...next, { id, name: clean, sessionIds: [...new Set(sessionIds)], created: now }]
}

export function renameProject(projects: Project[], id: string, name: string): Project[] {
  const clean = name.trim().slice(0, NAME_LIMIT)
  return clean ? projects.map(project => project.id === id ? { ...project, name: clean } : project) : projects
}

/** Move uma análise para um projeto manual; destino automático devolve a análise ao agrupamento por alvo. */
export function moveSession(projects: Project[], sessionId: string, targetId: string): Project[] {
  const next = withoutSession(projects, sessionId)
  if (targetId.startsWith(AUTO_PREFIX)) return next
  return next.map(project => project.id === targetId ? { ...project, sessionIds: [...project.sessionIds, sessionId] } : project)
}

/** Remover só desfaz o agrupamento; as análises continuam no histórico. */
export function removeProject(projects: Project[], id: string): Project[] {
  return projects.filter(project => project.id !== id)
}
