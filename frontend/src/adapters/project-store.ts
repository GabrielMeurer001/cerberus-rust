import { parseProjects, type Project, type ProjectPort } from '../domain/projects'

const key = 'cerberus.projects'

/** shortcut: organização só no localStorage deste navegador; trocar por adaptador Tauri/núcleo quando houver persistência real. */
export class LocalProjectStore implements ProjectPort {
  available = true

  constructor(private storage: Pick<Storage, 'getItem' | 'setItem'> | undefined = globalThis.localStorage) {}

  load(): Project[] {
    let raw: string | null | undefined
    try {
      raw = this.storage?.getItem(key)
    } catch {
      this.available = false
      return []
    }
    try {
      return raw ? parseProjects(JSON.parse(raw) as unknown) : []
    } catch {
      return [] // JSON corrompido: recomeça vazio sem quebrar a tela
    }
  }

  save(projects: Project[]) {
    try {
      this.storage?.setItem(key, JSON.stringify(projects))
      this.available = true
    } catch {
      this.available = false
    }
  }
}
