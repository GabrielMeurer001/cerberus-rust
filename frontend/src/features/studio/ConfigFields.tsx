import schema from '../../../../docs/12-Studio/studio-v1.schema.json'
import { type Kind, type Pin, type Revision, type StudioDocument } from '../../domain/studio'

const labels: Record<string, string> = {
  format: 'Formato',
  manifest: 'Manifesto nativo',
  booster_sha256: 'SHA-256 do modelo',
  feature_schema: 'Esquema de features',
  domain: 'Domínio de aplicação',
  source: 'Origem',
  license: 'Licença',
  training_scope: 'Escopo de treino',
  calibration: 'Calibração',
  lab_result: 'Resultado do Lab',
  pipeline: 'Pipeline',
  resources: 'Recursos',
  policy: 'Política',
  review_low: 'Início da faixa de revisão',
  review_high: 'Fim da faixa de revisão',
  fusion: 'Fusão',
  abstention: 'Abstenção',
  cpu_percent: 'CPU (%)',
  ram_mib: 'RAM (MiB)',
  parallelism: 'Processos paralelos',
  timeout_ms: 'Prazo (ms)',
  cache_mib: 'Cache (MiB)',
  disk_mib: 'Armazenamento (MiB)',
  priority: 'Prioridade',
  backend: 'Backend',
  adapter: 'Adaptador',
  binary_sha256: 'SHA-256 do binário',
  output_schema: 'Contrato de saída',
  formats: 'Formatos aceitos',
  capabilities: 'Permissões solicitadas',
  max_output_bytes: 'Limite de saída (bytes)',
  mode: 'Modo de extensão',
  source_sha256: 'SHA-256 da fonte',
  authorization: 'Autorização local',
  extractor: 'Extrator',
  embedding: 'Modelo de embedding',
  top_k: 'Trechos recuperados',
  optional_sections: 'Seções opcionais',
  font: 'Tipografia',
  density: 'Densidade',
  motion: 'Movimento',
  sound: 'Sons',
  palette: 'Paleta',
  config_sha256: 'Digest analítico',
  corpus: 'Corpus',
  split: 'Split',
  population: 'População',
  window: 'Janela temporal',
  run: 'Execução',
  environment: 'Ambiente',
  benign_count: 'Benignos',
  malicious_count: 'Maliciosos',
  operating_points: 'Pontos de operação',
}
interface FieldSchema {
  type?: string
  const?: string
  enum?: string[]
  minimum?: number
  maximum?: number
  items?: FieldSchema
  $ref?: string
}

export function ConfigFields({
  doc,
  items,
  change,
}: {
  doc: StudioDocument
  items: Revision[]
  change: (spec: StudioDocument['spec']) => void
}) {
  const set = (key: string, value: unknown) => change({ ...doc.spec, [key]: value })
  const fields: Record<string, FieldSchema> = schema.$defs[doc.kind].properties
  return (
    <div className="studio-fields">
      {Object.entries(fields).map(([key, field]) => {
        const value = doc.spec[key],
          label = labels[key] ?? key
        if (field.$ref) {
          const pin = value as Pin | undefined
          const options = items.filter(
            (r) =>
              r.doc.kind ===
              (
                { lab_result: 'benchmark', pipeline: 'pipeline', resources: 'resources', policy: 'policy' } as Record<
                  string,
                  Kind
                >
              )[key],
          )
          if (options.length)
            return (
              <label key={key}>
                {label}
                <select
                  value={pin?.sha256 ?? ''}
                  onChange={(e) => set(key, options.find((r) => r.pin.sha256 === e.target.value)!.pin)}
                >
                  {!options.some((r) => r.pin.sha256 === pin?.sha256) && (
                    <option value={pin?.sha256 ?? ''}>Referência externa ou ausente</option>
                  )}
                  {options.map((r) => (
                    <option key={r.pin.sha256} value={r.pin.sha256}>
                      {r.doc.presentation.name} · r{r.doc.revision}
                    </option>
                  ))}
                </select>
              </label>
            )
          return (
            <div key={key}>
              <small>{label}</small>
              <p className="mono">
                {pin?.id ?? 'Indisponível'} · r{pin?.revision ?? '—'}
              </p>
            </div>
          )
        }
        if (field.enum || field.const)
          return (
            <label key={key}>
              {label}
              <select value={String(value)} onChange={(e) => set(key, e.target.value)}>
                {(field.enum ?? [String(field.const)]).map((v) => (
                  <option key={v}>{v}</option>
                ))}
              </select>
            </label>
          )
        if (field.type === 'boolean')
          return (
            <label key={key} className="studio-check">
              <input type="checkbox" checked={value === true} onChange={(e) => set(key, e.target.checked)} />
              {label}
            </label>
          )
        if (field.type === 'number' || field.type === 'integer')
          return (
            <label key={key}>
              {label}
              <input
                type="number"
                step={field.type === 'integer' ? 1 : 'any'}
                min={field.minimum}
                max={field.maximum}
                value={String(value ?? '')}
                onChange={(e) => set(key, e.target.value === '' ? '' : e.target.valueAsNumber)}
              />
            </label>
          )
        if (field.type === 'array' && field.items?.enum) {
          const choices = value as string[]
          return (
            <fieldset key={key}>
              <legend>{label}</legend>
              {field.items.enum.map((v) => (
                <label className="studio-check" key={v}>
                  <input
                    type="checkbox"
                    checked={choices.includes(v)}
                    onChange={(e) => set(key, e.target.checked ? [...choices, v] : choices.filter((s) => s !== v))}
                  />
                  {v}
                </label>
              ))}
            </fieldset>
          )
        }
        if (key === 'palette') {
          const palette = value as Record<string, string>
          return (
            <fieldset key={key}>
              <legend>{label}</legend>
              {Object.entries(palette).map(([k, v]) => (
                <label key={k}>
                  {k === 'background' ? 'Fundo' : 'Texto'}
                  <input
                    type="color"
                    value={v}
                    onChange={(e) => set(key, { ...palette, [k]: e.target.value.toUpperCase() })}
                  />
                </label>
              ))}
            </fieldset>
          )
        }
        if (key === 'operating_points')
          return (
            <div key={key}>
              <small>{label}</small>
              {(value as { threshold: number; tpr: number; fpr: number }[]).slice(0, 20).map((p, i) => (
                <p key={i}>
                  Limiar {p.threshold} · TPR {p.tpr} · FPR {p.fpr}
                </p>
              ))}
            </div>
          )
        if (Array.isArray(value))
          return (
            <label key={key}>
              {label}
              <input value={value.join(',')} onChange={(e) => set(key, e.target.value.split(','))} />
            </label>
          )
        return (
          <label key={key}>
            {label}
            <input maxLength={256} value={String(value ?? '')} onChange={(e) => set(key, e.target.value)} />
          </label>
        )
      })}
    </div>
  )
}
