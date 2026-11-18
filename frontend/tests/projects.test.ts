import { expect, test } from 'vitest'
import { LocalProjectStore } from '../src/adapters/project-store'
import type { HistoryEntry, Session } from '../src/domain/contracts'
import { createProject, moveSession, organize, parseProjects, removeProject, renameProject } from '../src/domain/projects'

const entry = (id: string, title: string, started: number): HistoryEntry => ({
  session: { id, title, started } as Session, attention: 0, complete: 1, count: 1,
})
const history = [entry('a', 'meow.zip', 3), entry('b', 'catwalk.exe', 2), entry('c', 'meow.zip', 1)]

test('agrupa automaticamente análises do mesmo alvo, mais recente primeiro', () => {
  const groups = organize([], history)
  expect(groups.map(g => [g.name, g.entries.map(e => e.session.id)])).toEqual([['meow.zip', ['a', 'c']], ['catwalk.exe', ['b']]])
  expect(groups.every(g => !g.manual)).toBe(true)
})

test('projeto manual reivindica análises e mover devolve ao agrupamento por alvo', () => {
  let projects = createProject([], '  Mods de verão ', ['b', 'c'], 'p1', 10)
  expect(projects[0].name).toBe('Mods de verão')
  let groups = organize(projects, history)
  expect(groups.find(g => g.id === 'p1')?.entries.map(e => e.session.id)).toEqual(['b', 'c'])
  projects = moveSession(projects, 'c', 'auto:meow.zip')
  groups = organize(projects, history)
  expect(groups.find(g => g.name === 'meow.zip')?.entries.map(e => e.session.id)).toEqual(['a', 'c'])
  projects = renameProject(projects, 'p1', 'Instaladores')
  expect(projects[0].name).toBe('Instaladores')
  expect(organize(removeProject(projects, 'p1'), history)).toHaveLength(2)
})

test('JSON salvo inválido ou corrompido vira estado vazio', () => {
  expect(parseProjects({})).toEqual([])
  expect(parseProjects([{ id: 'auto:x', name: 'x', sessionIds: [], created: 1 }, { id: 'ok', name: 'Ok', sessionIds: ['a', 'a'], created: 1 }]))
    .toEqual([{ id: 'ok', name: 'Ok', sessionIds: ['a'], created: 1 }])
  const store = new LocalProjectStore({ getItem: () => '{quebrado', setItem: () => {} })
  expect(store.load()).toEqual([])
  expect(store.available).toBe(true)
})
