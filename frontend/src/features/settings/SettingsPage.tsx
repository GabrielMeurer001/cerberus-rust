import { CircleHelp, Home, Monitor, RotateCcw, ShieldCheck, Tv } from 'lucide-react'
import { Badge, Banner, PageHeading, PanelTitle } from '../../ui/primitives'

export type MotionSetting = 'system' | 'reduced' | 'off'
const movement: { id: MotionSetting; label: string; detail: string }[] = [
  { id: 'system', label: 'Seguir sistema', detail: 'Respeita a preferência de movimento do sistema.' },
  { id: 'reduced', label: 'Reduzido', detail: 'Mantém apenas transições locais breves em ações diretas.' },
  { id: 'off', label: 'Desativado', detail: 'Exibe as mudanças de estado imediatamente.' },
]

export function Settings({
  value,
  change,
  status,
  crt,
  toggleCrt,
  homeName,
  onChangeHomeName,
  defaultHomeName,
}: {
  value: MotionSetting
  change: (value: MotionSetting) => void
  status: string
  crt: boolean
  toggleCrt: (next: boolean) => void
  homeName: string
  onChangeHomeName: (next: string) => void
  defaultHomeName: string
}) {
  return <>
    <PageHeading title="Configurações">Nome da casa, movimento e estilo visual. Os gatinhos ficam em Companheiros.</PageHeading>
    <section className="panel">
      <PanelTitle title="Nome da casa" icon={<Home size={20} aria-hidden="true" />} />
      <div className="companion-config">
        <label className="home-name-field" htmlFor="home-name-input">
          <span>Nome na tela inicial</span>
          <div className="home-name-row">
            <input
              id="home-name-input"
              type="text"
              maxLength={36}
              placeholder={defaultHomeName}
              value={homeName}
              onChange={event => onChangeHomeName(event.target.value)}
            />
            <button
              type="button"
              className="button secondary compact"
              disabled={homeName.trim() === defaultHomeName}
              onClick={() => onChangeHomeName(defaultHomeName)}
            >
              <RotateCcw aria-hidden="true" /> Restaurar padrão
            </button>
          </div>
          <small>Exibido no título principal do Dashboard e na barra lateral. Salvo localmente neste navegador.</small>
        </label>

      </div>
    </section>

    <div className="settings-panels">
      <section className="panel">
        <PanelTitle title="Movimento" icon={<Monitor size={20} aria-hidden="true" />} />
        <fieldset className="movement"><legend className="sr-only">Preferência de movimento</legend>
          {movement.map(item => <label key={item.id}><input type="radio" name="motion" value={item.id} checked={value === item.id} onChange={() => change(item.id)} />
            <span><strong>{item.label}</strong><small>{item.detail}</small></span></label>)}
        </fieldset>
        {status && <div className="setting-status"><Banner tone={status === 'Preferência salva.' ? 'success' : 'warning'}>{status}</Banner></div>}
      </section>
      <div className="settings-side">
        <section className="panel">
          <PanelTitle title="Estilo retrô" icon={<Tv size={20} aria-hidden="true" />} />
          <div className="movement">
            <label>
              <input type="checkbox" checked={crt} onChange={event => toggleCrt(event.target.checked)} />
              <span>
                <strong>Modo lo-fi</strong>
                <small>Grade CRT suave sobre a tela, como um monitor antigo. Desligado por padrão para máxima nitidez; também fica no rodapé da barra lateral.</small>
              </span>
            </label>
          </div>
        </section>
        <section className="panel">
          <PanelTitle title="Sobre este protótipo" icon={<CircleHelp size={20} aria-hidden="true" />} />
          <div className="preview-body"><Badge tone="info">Dados simulados</Badge>
            <p>Interface 16-bit offline. As análises, a Biblioteca e a quarentena usam dados simulados nesta visita.</p>
            <p className="build-version"><ShieldCheck size={18} aria-hidden="true" /> Cerberus UI <span className="mono">0.2.0</span></p>
          </div>
        </section>
      </div>
    </div>
  </>
}
