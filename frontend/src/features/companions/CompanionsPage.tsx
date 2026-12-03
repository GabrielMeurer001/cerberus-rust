import { Check, Heart } from 'lucide-react'
import { CAT_PROFILES, getCatProfile, HeroPortrait, PixelMascot, type CatId, type MascotMood } from '../../ui/PixelMascot'
import { Badge, PageHeading, PanelTitle } from '../../ui/primitives'

const moods: { id: MascotMood; label: string }[] = [
  { id: 'idle', label: 'Parado' },
  { id: 'scanning', label: 'Analisando' },
  { id: 'alert', label: 'Achou algo' },
  { id: 'guide', label: 'Explicando' },
  { id: 'sleep', label: 'Repouso' },
  { id: 'wave', label: 'Oi!' },
]

export function CompanionsPage({ catId, onSelectCat, active }: { catId: CatId; onSelectCat: (next: CatId) => void; active: boolean }) {
  const current = getCatProfile(catId)
  return <>
    <PageHeading title="Companheiros">Escolha quem acompanha suas análises. O companheiro aparece no Dashboard, nas análises e na Biblioteca.</PageHeading>

    <section className="panel companion-spotlight" aria-labelledby="spotlight-title">
      <div className="hero-portrait"><HeroPortrait catId={current.id} size={150} /></div>
      <div className="hero-copy">
        <span className="eyebrow"><Heart aria-hidden="true" /> Companheiro atual</span>
        <h2 id="spotlight-title">{current.name}</h2>
        <p>{current.role} · {current.vibe}. {active ? 'Agora mesmo está acompanhando uma análise.' : 'Pronto para a próxima análise.'}</p>
      </div>
      <ul className="mood-strip" aria-label={`Estados de ${current.name}`}>
        {moods.map(mood => <li key={mood.id}>
          <span className="crew-frame"><PixelMascot catId={current.id} mood={mood.id} size={89} decorative /></span>
          <small>{mood.label}</small>
        </li>)}
      </ul>
    </section>

    <section className="panel">
      <PanelTitle title="Escolher companheiro" icon={<Heart size={20} aria-hidden="true" />} action={<Badge tone="neutral">{CAT_PROFILES.length} gatinhos</Badge>} />
      <div className="cat-grid" role="group" aria-label="Selecionar companheiro">
        {CAT_PROFILES.map(cat => {
          const selected = cat.id === catId
          return <button key={cat.id} type="button" className="cat-card" aria-pressed={selected} onClick={() => onSelectCat(cat.id)}>
            <span className="crew-frame"><PixelMascot catId={cat.id} mood={selected ? 'wave' : 'idle'} size={89} decorative /></span>
            <strong>{cat.name}</strong>
            <Badge tone={selected ? 'purple' : 'neutral'}>{selected ? <><Check size={12} aria-hidden="true" /> Escolhido</> : cat.role}</Badge>
            <small>{cat.vibe}</small>
          </button>
        })}
      </div>
    </section>
  </>
}
