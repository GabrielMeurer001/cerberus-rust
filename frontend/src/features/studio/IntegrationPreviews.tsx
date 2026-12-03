import { useState } from 'react'
import type { StudioDocument } from '../../domain/studio'
import { Badge } from '../../ui/primitives'

export function ToolPreview({ doc }: { doc: StudioDocument }) {
  const [installed, setInstalled] = useState(false)
  const [state, setState] = useState('')
  return (
    <div className="studio-sub">
      <h3>Instalação e isolamento · simulação</h3>
      <p>
        Adaptador {doc.id} · r{doc.revision}. Entrada privada, sem rede. Limite de saída:{' '}
        {String(doc.spec.max_output_bytes)} bytes.
      </p>
      <div className="studio-row">
        <Badge tone={installed ? 'purple' : 'neutral'}>
          {installed ? 'Instalado na simulação' : 'Disponível no catálogo'}
        </Badge>
        <button
          onClick={() => {
            setInstalled(!installed)
            setState('')
          }}
        >
          {installed ? 'Remover da simulação' : 'Simular instalação'}
        </button>
        <button
          disabled={!installed}
          onClick={() => setState('Contrato de saída reconhecido na fixture. Contenção real pendente de TOOL-01.')}
        >
          Verificar adaptador simulado
        </button>
      </div>
      <p role="status">{state}</p>
    </div>
  )
}

export function IndexPreview({ doc }: { doc: StudioDocument }) {
  const [embedding, setEmbedding] = useState('compact')
  const [llm, setLlm] = useState('offline')
  const [indexed, setIndexed] = useState('')
  const signature = JSON.stringify([doc.spec.source_sha256, embedding, doc.spec.extractor])
  const status = !indexed
    ? 'Aguardando simulação'
    : indexed === signature
      ? 'Índice demonstrativo disponível'
      : 'Índice desatualizado'
  return (
    <div className="studio-sub">
      <h3>Recuperação e grafo · simulação</h3>
      <div className="studio-fields">
        <label>
          Embedding do experimento
          <select value={embedding} onChange={(e) => setEmbedding(e.target.value)}>
            <option value="compact">Compacto · exemplo</option>
            <option value="large">Multilíngue · exemplo</option>
          </select>
        </label>
        <label>
          Modelo de linguagem local
          <select value={llm} onChange={(e) => setLlm(e.target.value)}>
            <option value="offline">Recuperação sem geração</option>
            <option value="local">LLM local · exemplo</option>
          </select>
        </label>
      </div>
      <p>
        {String(doc.spec.source)} → {embedding} → índice r{doc.revision} → {String(doc.spec.top_k)} trechos
        {llm === 'local' ? ' → geração com citação' : ''}
      </p>
      <div className="studio-row">
        <Badge>{status}</Badge>
        <button onClick={() => setIndexed(signature)}>Simular indexação</button>
      </div>
      <p>
        A prévia usa somente metadados. Leitura de conteúdo, índice persistente e geração local aguardam integração.
      </p>
    </div>
  )
}
