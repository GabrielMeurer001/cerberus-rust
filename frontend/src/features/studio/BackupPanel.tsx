import { useRef, useState } from 'react'
import { downloadText, mergeDocuments, packageText, readPackage, type Workspace } from '../../adapters/studio-demo'
export function BackupPanel({ workspace, commit }: { workspace: Workspace; commit: (w: Workspace) => Promise<void> }) {
  const input = useRef<HTMLInputElement>(null)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  return (
    <details className="panel studio-card">
      <summary>Backup e restauração do catálogo</summary>
      <p>
        O arquivo inclui as revisões de configuração. A restauração combina revisões e preserva o perfil ativo. Binários
        e documentos de origem ficam fora da cópia.
      </p>
      <div className="studio-row">
        <button
          onClick={() => downloadText('cerberus-studio-backup.json', packageText(workspace.items.map((r) => r.doc)))}
        >
          Exportar catálogo
        </button>
        <button onClick={() => input.current?.click()}>Restaurar revisões</button>
        <input
          hidden
          type="file"
          ref={input}
          accept=".json"
          onChange={async (e) => {
            const f = e.target.files?.[0]
            e.target.value = ''
            if (!f) return
            setError('')
            setMessage('')
            try {
              if (f.size > 1048576) throw Error('Pacote acima de 1 MiB.')
              const docs = readPackage(await f.text())
              const items = await mergeDocuments(workspace.items, docs)
              await commit({ ...workspace, items })
              setMessage('Revisões restauradas. Perfil ativo preservado.')
            } catch (err) {
              setError(err instanceof Error ? err.message : 'Falha na restauração.')
            }
          }}
        />
      </div>
      {message && <p role="status">{message}</p>}
      {error && <p role="alert">{error}</p>}
    </details>
  )
}
