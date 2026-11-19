import { useState } from 'react'
import { Cat, Cpu, Shield, Star } from 'lucide-react'
import type { StudioDocument } from '../../domain/studio'
import { CAT_PROFILES, PixelMascot, getCatProfile } from '../../ui/PixelMascot'

const icons = new Map([
  ['cat', Cat],
  ['chip', Cpu],
  ['shield', Shield],
  ['star', Star],
])

export function Identity({
  doc,
  change,
}: {
  doc: StudioDocument
  change: (p: StudioDocument['presentation']) => void
}) {
  const p = doc.presentation
  const Icon = icons.get(p.icon ?? 'cat') ?? Cat
  return (
    <div className="studio-identity">
      <div className="studio-mark" style={{ borderColor: p.color ?? 'var(--accent)' }}>
        <PixelMascot catId={getCatProfile(p.mascot).id} size={72} decorative />
        <Icon size={16} aria-hidden="true" />
      </div>
      <div className="studio-fields">
        <label>
          Nome de exibição
          <input value={p.name} maxLength={120} onChange={(e) => change({ ...p, name: e.target.value })} />
        </label>
        <label>
          Mascote
          <select value={p.mascot ?? 'momo'} onChange={(e) => change({ ...p, mascot: e.target.value })}>
            {CAT_PROFILES.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          Descrição
          <input
            value={p.description ?? ''}
            maxLength={256}
            onChange={(e) => change({ ...p, description: e.target.value })}
          />
        </label>
        <label>
          Cor
          <input type="color" value={p.color ?? '#f2a7c8'} onChange={(e) => change({ ...p, color: e.target.value })} />
        </label>
        <label>
          Ícone
          <select value={p.icon ?? 'cat'} onChange={(e) => change({ ...p, icon: e.target.value })}>
            {Array.from(icons.keys()).map((v) => (
              <option key={v}>{v}</option>
            ))}
          </select>
        </label>
      </div>
    </div>
  )
}

export function KnowledgeImport({ change }: { change: (patch: Record<string, unknown>) => void }) {
  const [message, setMessage] = useState('')
  const [allowed, setAllowed] = useState(false)
  return (
    <div className="studio-sub">
      <h3>Documento autorizado</h3>
      <label className="studio-check">
        <input type="checkbox" checked={allowed} onChange={(e) => setAllowed(e.target.checked)} />
        Tenho autorização para usar este documento.
      </label>
      <label>
        Registrar fonte local
        <input
          disabled={!allowed}
          type="file"
          onChange={async (e) => {
            const f = e.target.files?.[0]
            if (!f) return
            if (f.size > 2 * 1024 * 1024) {
              setMessage('Selecione um documento de até 2 MiB.')
              return
            }
            try {
              const digest = await crypto.subtle.digest('SHA-256', await f.arrayBuffer())
              change({
                source: f.name,
                source_sha256: Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join(''),
                authorization: 'user-local',
              })
              setMessage('Identidade calculada. Salve a revisão. Indexação e recuperação aguardam o Knowledge local.')
            } catch {
              setMessage('Não foi possível ler o documento.')
            }
          }}
        />
      </label>
      <p role="status">{message}</p>
      <a href="#/knowledge">Abrir Biblioteca →</a>
    </div>
  )
}
