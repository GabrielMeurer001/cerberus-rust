import decorAlert from '../assets/art/decor-3.png'
import decorNap from '../assets/art/decor-4.png'
import decorPaws from '../assets/art/decor-6.png'
import decorPeek from '../assets/art/decor-2.png'
import decorWalk from '../assets/art/decor-1.png'
import decorYarn from '../assets/art/decor-5.png'
import emptyBox from '../assets/art/empty-1.png'
import emptyChase from '../assets/art/empty-2.png'
import emptySpill from '../assets/art/empty-3.png'
import heroPortrait from '../assets/art/hero-portrait.png'
import logoCat from '../assets/art/logo-cat.png'
import sceneWindow from '../assets/art/scene-window.png'
import sleepyCushion from '../assets/art/sleepy-cushion.png'

export type CatId = 'momo' | 'sumi' | 'yuki' | 'tora' | 'kuro' | 'nori'
export type MascotMood = 'idle' | 'scanning' | 'alert' | 'guide' | 'sleep' | 'wave'

export interface CatProfile {
  id: CatId
  name: string
  role: string
  vibe: string
}

export const CAT_PROFILES: CatProfile[] = [
  { id: 'momo', name: 'Momo', role: 'Guardiã Tricolor', vibe: 'Calico de lencinho rosa, a anfitriã da casa' },
  { id: 'sumi', name: 'Sumi', role: 'Sentinela Noturna', vibe: 'Gato preto de olhos dourados e sininho' },
  { id: 'yuki', name: 'Yuki', role: 'Inspetora Lunar', vibe: 'Branca e felpuda, olhos bicolores e laço' },
  { id: 'tora', name: 'Tora', role: 'Tigrado Lo-Fi', vibe: 'Laranja listrado de cachecol menta' },
  { id: 'kuro', name: 'Kuro', role: 'Siamês Espresso', vibe: 'Creme com máscara café e coleira lilás' },
  { id: 'nori', name: 'Nori', role: 'Analista de Óculos', vibe: 'Cinza de peito branco, curiosa e metódica' },
]

type Pose = 'sit' | 'walk' | 'alert' | 'lick' | 'sleep' | 'wave'
const POSE: Record<MascotMood, Pose> = { idle: 'sit', scanning: 'walk', alert: 'alert', guide: 'lick', sleep: 'sleep', wave: 'wave' }

// Poses pixelizadas de assets-raw/ (ver assets-raw/pixelize.py): todas no mesmo quadro, pés alinhados embaixo.
const FRAME = { w: 89, h: 90 }
const POSES = import.meta.glob<string>('../assets/cats/*.png', { eager: true, import: 'default' })
const poseSrc = (cat: CatId, pose: Pose) => POSES[`../assets/cats/${cat}-${pose}.png`]

const MOOD_LABEL: Record<MascotMood, string> = {
  idle: 'de olho no ambiente',
  scanning: 'examinando sinais estáticos',
  alert: 'com achados pendentes de revisão',
  guide: 'pronto para explicar dúvidas',
  sleep: 'em repouso',
  wave: 'dando oi',
}

export function isCatId(value: string): value is CatId {
  return CAT_PROFILES.some(cat => cat.id === value)
}

export function getCatProfile(catId?: string): CatProfile {
  return CAT_PROFILES.find(item => item.id === catId) ?? CAT_PROFILES[0]
}

/** Arte pixelada: escala inteira acima do tamanho nativo (nítida); abaixo dele reduz suavemente. */
function Art({ src, w, h, size, label, className }: {
  src: string; w: number; h: number; size: number; label?: string; className?: string
}) {
  const scale = size >= w ? Math.max(1, Math.round(size / w)) : size / w
  return <img className={'pixel-art' + (className ? ' ' + className : '')} src={src} width={Math.round(w * scale)} height={Math.round(h * scale)}
    data-smooth={scale < 1 || undefined} alt={label ?? ''} aria-hidden={label ? undefined : true} draggable={false} />
}

/** `size` é a largura desejada em px. */
export function PixelMascot({ catId = 'momo', mood = 'idle', size = 96, decorative = false }: {
  catId?: CatId
  mood?: MascotMood
  size?: number
  decorative?: boolean
}) {
  const cat = getCatProfile(catId)
  return <Art src={poseSrc(cat.id, POSE[mood])} w={FRAME.w} h={FRAME.h} size={size} className="pixel-mascot"
    label={decorative ? undefined : `${cat.name} — ${cat.role}, ${MOOD_LABEL[mood]}`} />
}

/** Retrato grande do hero; só a Momo tem arte dedicada, os outros usam a pose acenando. */
export function HeroPortrait({ catId = 'momo', size = 150 }: { catId?: CatId; size?: number }) {
  if (catId !== 'momo') return <PixelMascot catId={catId} mood="wave" size={size} />
  return <Art src={heroPortrait} w={250} h={250} size={size} label={`${getCatProfile(catId).name} dando oi`} />
}

export function PixelEmblem({ size = 44 }: { size?: number }) {
  return <Art src={logoCat} w={223} h={223} size={size} label="Símbolo do Cerberus" />
}

export function SleepyCushionCat({ size = 120 }: { size?: number }) {
  return <Art src={sleepyCushion} w={250} h={250} size={size} className="sleepy-cat" />
}

export function LofiWindowScene() {
  return <img className="lofi-window-img pixel-art" src={sceneWindow} width={354} height={176} alt="" aria-hidden="true" draggable={false} />
}

const DECOR = { walk: decorWalk, peek: decorPeek, alert: decorAlert, nap: decorNap, yarn: decorYarn, paws: decorPaws }
export type DecorKind = keyof typeof DECOR

export function DecorCat({ kind, size = 72 }: { kind: DecorKind; size?: number }) {
  return <DecorImage src={DECOR[kind]} size={size} />
}

const EMPTY = { empty: emptyBox, loading: emptyChase, error: emptySpill }
export function EmptyCat({ kind, size = 96 }: { kind: keyof typeof EMPTY; size?: number }) {
  return <DecorImage src={EMPTY[kind]} size={size} />
}

/** Recortes com tamanho próprio: a largura manda e a altura segue a proporção natural. */
function DecorImage({ src, size }: { src: string; size: number }) {
  return <img className="pixel-art decor-art" src={src} style={{ width: size }} alt="" aria-hidden="true" draggable={false} />
}
