import { useState } from 'react'
import type { StudioDocument } from '../../domain/studio'

import { appearanceKey, readAppearance } from '../../adapters/studio-appearance'

export function AppearanceControls({ doc }: { doc: StudioDocument }) {
  const [options, setOptions] = useState(readAppearance)
  const [message, setMessage] = useState('')
  const palette = doc.spec.palette as Record<string, string>
  const optionsByField = {
    palette: { plum: 'Ameixa', forest: 'Bosque', night: 'Meia-noite' },
    density: { comfortable: 'Confortável', compact: 'Compacta' },
    font: { normal: 'Atkinson', mono: 'Monoespaçada' },
    layout: { standard: 'Padrão', 'charts-first': 'Gráficos em destaque' },
    charts: { classic: 'Clássicos', contrast: 'Contraste reforçado' },
  }
  function apply() {
    try {
      localStorage.setItem(appearanceKey, JSON.stringify(options))
      window.dispatchEvent(new Event('studio-appearance'))
      setMessage('Preferências aplicadas ao aplicativo.')
      if (options.sound) {
        const ctx = new AudioContext()
        const tone = ctx.createOscillator(),
          volume = ctx.createGain()
        tone.frequency.value = 440
        volume.gain.value = 0.025
        tone.connect(volume).connect(ctx.destination)
        tone.onended = () => {
          void ctx.close()
        }
        tone.start()
        tone.stop(ctx.currentTime + 0.08)
      }
    } catch {
      setMessage('Não foi possível salvar ou reproduzir a confirmação.')
    }
  }
  return (
    <section className="studio-sub">
      <h3>Prévia do tema importável</h3>
      <div
        className="studio-swatch"
        style={{
          background: palette.background,
          color: palette.foreground,
          padding: doc.spec.density === 'compact' ? 12 : 24,
          fontFamily: doc.spec.font === 'pixel' ? 'var(--pixel)' : 'var(--sans)',
        }}
      >
        Cerberus · Cobertura parcial
      </div>
      <h3>Preferências do aplicativo</h3>
      <div className="studio-fields">
        {(Object.keys(optionsByField) as (keyof typeof optionsByField)[]).map((field, i) => (
          <label key={field}>
            {
              [
                'Paleta do aplicativo',
                'Densidade do aplicativo',
                'Fonte de leitura',
                'Layout do dashboard',
                'Estilo dos gráficos',
              ][i]
            }
            <select value={options[field]} onChange={(e) => setOptions({ ...options, [field]: e.target.value })}>
              {Object.entries(optionsByField[field]).map(([v, text]) => (
                <option key={v} value={v}>
                  {text}
                </option>
              ))}
            </select>
          </label>
        ))}
      </div>
      <label className="studio-check">
        <input
          type="checkbox"
          checked={options.sound}
          onChange={(e) => setOptions({ ...options, sound: e.target.checked })}
        />
        Som de confirmação
      </label>
      <button onClick={apply}>Aplicar preferências visuais</button>
      <p role="status">{message}</p>
      <a href="#/configuracoes">Configurar movimento, fonte do chat e modo CRT →</a>
      <a href="#/companheiros">Escolher mascote do aplicativo →</a>
    </section>
  )
}
