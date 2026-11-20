import { Archive, Home, MessageSquare, Monitor, RotateCcw, Tv } from 'lucide-react'
import type { ChatFont } from '../../domain/chat'
import { PageHeading, PanelTitle } from '../../ui/primitives'
import { LocalDataPanel, type LocalData } from './LocalDataPanel'

export type MotionSetting = 'system' | 'reduced' | 'off'
const movement: { id: MotionSetting; label: string; detail: string }[] = [
  { id: 'system', label: 'Seguir sistema', detail: 'Usa o ajuste do sistema.' },
  { id: 'reduced', label: 'Reduzido', detail: 'Transições curtas.' },
  { id: 'off', label: 'Desativado', detail: 'Sem transições.' },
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
  chatFont,
  onChangeChatFont,
  chatFontTemporary,
  localData,
  quarantine,
}: {
  value: MotionSetting
  change: (value: MotionSetting) => void
  status: string
  crt: boolean
  toggleCrt: (next: boolean) => void
  homeName: string
  onChangeHomeName: (next: string) => void
  defaultHomeName: string
  chatFont: ChatFont
  onChangeChatFont: (font: ChatFont) => void
  chatFontTemporary: boolean
  localData?: LocalData
  quarantine?: { enabled: boolean; change: (next: boolean) => void }
}) {
  return <>
    <PageHeading title="Configurações" />
    <div className="settings-panels">
      <section className="panel">
        <PanelTitle title="Nome da casa" icon={<Home size={20} aria-hidden="true" />} />
        <div className="settings-body home-name-field">
          <label htmlFor="home-name-input">Nome na tela inicial</label>
          <div className="home-name-row">
            <input id="home-name-input" type="text" maxLength={36} placeholder={defaultHomeName} value={homeName}
              onChange={event => onChangeHomeName(event.target.value)} />
            <button type="button" className="button secondary compact" disabled={homeName.trim() === defaultHomeName}
              onClick={() => onChangeHomeName(defaultHomeName)}>
              <RotateCcw aria-hidden="true" /> Restaurar padrão
            </button>
          </div>
          <small>Exibido no Dashboard e na barra lateral.</small>
        </div>
      </section>
      <section className="panel">
        <PanelTitle title="Chat" icon={<MessageSquare size={20} aria-hidden="true" />} />
        <div className="settings-body">
          <fieldset className="settings-font" aria-describedby="chat-font-help">
            <legend>Fonte ao digitar</legend>
            <label>
              <input type="radio" name="chat-font" value="normal" checked={chatFont === 'normal'} onChange={() => onChangeChatFont('normal')} />
              <span>Normal</span>
            </label>
            <label>
              <input type="radio" name="chat-font" value="pixel" checked={chatFont === 'pixel'} onChange={() => onChangeChatFont('pixel')} />
              <span>Pixelada</span>
            </label>
          </fieldset>
          <small id="chat-font-help">Mensagens enviadas e respostas usam fonte normal.</small>
          {chatFontTemporary && <p className="settings-feedback" role="status">A fonte foi aplicada durante esta visita.</p>}
        </div>
      </section>
      <section className="panel">
        <PanelTitle title="Movimento" icon={<Monitor size={20} aria-hidden="true" />} />
        <div className="settings-body">
          <fieldset className="movement"><legend className="sr-only">Preferência de movimento</legend>
            {movement.map(item => <label key={item.id}><input type="radio" name="motion" value={item.id} checked={value === item.id} onChange={() => change(item.id)} />
              <span><strong>{item.label}</strong><small>{item.detail}</small></span></label>)}
          </fieldset>
          {status && <p className="settings-feedback" role="status">{status}</p>}
        </div>
      </section>
      <section className="panel">
        <PanelTitle title="Estilo retrô" icon={<Tv size={20} aria-hidden="true" />} />
        <div className="settings-body">
          <div className="movement">
            <label>
              <input type="checkbox" checked={crt} onChange={event => toggleCrt(event.target.checked)} />
              <span>
                <strong>Modo lo-fi</strong>
                <small>Aplica uma grade CRT suave sobre a tela.</small>
              </span>
            </label>
          </div>
        </div>
      </section>
      {quarantine && <section className="panel">
        <PanelTitle title="Quarentena" icon={<Archive size={20} aria-hidden="true" />} />
        <div className="settings-body movement">
          <label>
            <input type="checkbox" checked={quarantine.enabled} onChange={event => quarantine.change(event.target.checked)} />
            <span>
              <strong>Quarentena automática</strong>
              <small>Ao fim de cada análise, move para o cofre do Cerberus os arquivos com ameaça identificada. Suspeitos ficam onde estão. Restaurar ou excluir é na tela Quarentena.</small>
            </span>
          </label>
        </div>
      </section>}
      {localData && <LocalDataPanel data={localData} />}
    </div>
    <p className="settings-version">Cerberus UI <span className="mono">0.2.0</span> · Protótipo offline</p>
  </>
}
