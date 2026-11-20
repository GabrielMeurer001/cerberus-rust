import { useState } from 'react'
import { manifest } from '../../adapters/studio-demo'
import type { StudioDocument } from '../../domain/studio'

export function ManifestImport({ onImport }: { onImport: (doc: StudioDocument) => Promise<void> }) {
  const [status, setStatus] = useState('')
  const [file, setFile] = useState<File>()
  const [booster, setBooster] = useState<File>()
  const [busy, setBusy] = useState(false)
  async function inspect() {
    if (!file) return
    setBusy(true)
    try {
      if (file.size > 64 * 1024) throw Error('Manifesto acima de 64 KiB.')
      const bytes = await file.arrayBuffer()
      const value: unknown = JSON.parse(new TextDecoder().decode(bytes))
      if (
        !value ||
        typeof value !== 'object' ||
        !('format' in value) ||
        value.format !== 'cerberus-lgbm/1' ||
        !('booster_sha256' in value) ||
        typeof value.booster_sha256 !== 'string' ||
        !/^[a-f0-9]{64}$/.test(value.booster_sha256) ||
        !('name' in value) ||
        typeof value.name !== 'string' ||
        !('feature_schema_version' in value) ||
        typeof value.feature_schema_version !== 'string' ||
        !('threshold' in value) ||
        typeof value.threshold !== 'number' ||
        value.threshold <= 0 ||
        value.threshold >= 1 ||
        !('booster_file' in value) ||
        typeof value.booster_file !== 'string'
      )
        throw Error('Manifesto nativo inválido.')
      const hash = async (data: ArrayBuffer) =>
        Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', data)), (b) =>
          b.toString(16).padStart(2, '0'),
        ).join('')
      if (booster) {
        if (booster.size > 32 * 1024 * 1024) throw Error('O verificador do Studio aceita boosters de até 32 MiB.')
        if (booster.name !== value.booster_file || (await hash(await booster.arrayBuffer())) !== value.booster_sha256)
          throw Error('Nome ou SHA-256 do booster divergente.')
      }
      const digest = await hash(bytes)
      const doc: StudioDocument = {
        kind: 'model',
        schema_version: 1,
        id: 'model-' + digest.slice(0, 32),
        revision: 1,
        presentation: { name: value.name },
        spec: {
          format: value.format,
          manifest: { id: 'manifest-' + digest.slice(0, 32), revision: 1, sha256: digest },
          booster_sha256: value.booster_sha256,
          feature_schema: value.feature_schema_version,
          domain: 'Declarado pelo fornecedor',
          source: file.name,
          license: 'Desconhecida',
          training_scope: 'Desconhecido',
          calibration: 'Desconhecida',
        },
      }
      await onImport(doc)
      setStatus(
        (value.feature_schema_version === manifest.feature_schema_version
          ? 'Esquema de features reconhecido.'
          : 'Features incompatíveis com o avaliador atual.') +
          ' ' +
          (booster ? 'Hash do booster conferido.' : 'Booster não verificado.') +
          ' Catalogado inativo. A validação das árvores aguarda o núcleo.',
      )
    } catch (e) {
      setStatus(e instanceof Error ? e.message : 'Falha na leitura.')
    } finally {
      setBusy(false)
    }
  }
  return (
    <details className="panel studio-card">
      <summary>Importar manifesto LightGBM local</summary>
      <div className="studio-fields">
        <label>
          Manifesto JSON
          <input
            type="file"
            accept=".json"
            onChange={(e) => {
              setFile(e.target.files?.[0])
              setStatus('')
            }}
          />
        </label>
        <label>
          Booster opcional
          <input
            type="file"
            onChange={(e) => {
              setBooster(e.target.files?.[0])
              setStatus('')
            }}
          />
        </label>
      </div>
      <button disabled={busy || !file} onClick={inspect}>
        Conferir e catalogar
      </button>
      <p role="status">{status}</p>
    </details>
  )
}
