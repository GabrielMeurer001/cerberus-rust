---
id: KN-ARQ
title: Arquitetura e dados do Cerberus Knowledge
status: provisorio
owner: arquitetura
updated: 2026-11-17
---

# Arquitetura e dados do Cerberus Knowledge

[Visão](Visao-e-Requisitos.md) · [Segurança e atualização](Seguranca-e-Atualizacao.md) · [Aceite](Criterios-de-Aceite.md)

O subsistema pode começar como módulo Rust local com portas tipadas `Search`, `Ask`, `Import`, `Update` e `Collections`. As caixas representam responsabilidades e fronteiras lógicas. A busca funciona diretamente. Geração e consulta ao scanner entram quando seus gates passarem. [ADR-005](../08-ADRs/ADR-005-Busca-do-Knowledge.md) · [ADR-007](../08-ADRs/ADR-007-Knowledge-e-Evidencias.md).

## Ingestão

**Objetivo.** Transformar dados de origem em documentos, trechos e índice reconstruível (`KN-F04`, `KN-AC06`, `KN-AC07`). Setas representam dados validados na passagem. Limite leitura por tamanho, tipo, quantidade e tempo. Falha de parser mantém a geração ativa e produz erro por documento. Quando for necessário suportar formatos complexos, a fronteira de parser exige revisão antes de ampliar o escopo.

```mermaid
flowchart LR
    A["Markdown, TXT ou pacote de dados"] --> B["Validação de formato e orçamento"]
    B --> C["Extração e normalização inertes"]
    C --> D["Versão, origem, licença e trechos"]
    D --> E["Persistência de fonte autorizada"]
    E --> F["Índice derivado em preparação"]
    F --> G["Geração ativa após validação"]
```

Use hash para detectar conteúdo idêntico sem fundir identidades, licenças, versões ou permissões. Deduplicação física é opcional e limitada à fronteira de retenção e acesso. Um trecho mantém ponteiro estável para a versão e o localizador na fonte. Metadados declarados por terceiros passam por curadoria quando entram na base oficial.

## Consulta e explicação

**Objetivo.** Garantir isolamento e citações verificáveis (`KN-F02`, `KN-F03`, `KN-F05`). A aplicação resolve o escopo antes de recuperar conteúdo. A mesma autorização vale para contexto, referências, caches e quaisquer dados de evidência. Em busca sem suporte, informe a lacuna. Quando a geração falhar ou perder suporte, preserve a busca e mostre referências validadas.

```mermaid
flowchart TD
    A["Pergunta com coleções selecionadas"] --> B["Rust resolve acesso e gerações permitidas"]
    B --> T["Recuperação textual e filtros técnicos"]
    B -.-> S["Recuperação semântica futura"]
    B -.-> E["Leitura autorizada de fatos do scanner"]
    T --> R["Relevância e contexto em Rust"]
    S -.-> R
    E -.-> R
    R --> D["Resultados e trechos citáveis"]
    R -.-> M["Modelo local opcional sem ferramentas"]
    M --> C["Validação de citações e suporte"]
    C --> O["Resposta fundamentada ou abstenção"]
```

O recuperador recebe somente coleções e versões autorizadas. Consultas que não consigam restringir a recuperação adequadamente usam índices segregados ou outra estratégia antes de fazer ranking. A aplicação revalida cada item antes de montar o contexto e antes de apresentar a resposta, inclusive se o acesso mudar durante a consulta. Similaridade e relevância ajudam a localizar conteúdo. Alegações factuais precisam de fonte que as sustente. Citações usam IDs retornados pelo recuperador, versão, localizador e hash quando disponível. Para resposta gerada, links se resolvem a partir dos IDs validados. Avalie suporte semântico com rubrica e revisão humana, além de verificar formatos e IDs.

## Modelo conceitual

| Registro | Campos e vínculos |
| --- | --- |
| Collection | `collection_id`, camada, origem, titular, versão de configuração, referências a documentos e estado de ativação definido pela aplicação. |
| DocumentVersion | `document_id`, versão, coleção, hash, referência ao original quando permitido, fonte, editor, autor, idioma, licença, datas de publicação/importação/revisão e validade. |
| Chunk | `chunk_id`, versão do documento, localizador reproduzível, estratégia de segmentação e versão, conteúdo normalizado ou referência. |
| Concept / Relation | Conceito extensível (família, categoria, técnica, método, prevenção ou recuperação), relação tipada, fonte e versão. O aplicativo interpreta o vínculo. |
| IndexGeneration | Geração, revisão das fontes, versão do extrator e chunking, motor e schema de índice. Para vetores, identidade e versão do modelo, dimensão, métrica e normalização. |
| PackRelease | Identidade e versão, editor, manifesto/digest, origem, status de verificação e compatibilidade. O catálogo armazena resultados de verificações feitas em Rust. |
| EvidenceReference | Referência à sessão/sujeito/evidência/achado, versão da origem, tipo de dado, cobertura e instante. Consultada sob autorização delimitada. |
| Citation | Tipo de origem, identidade, versão e localizador. Mantém documentos, inferências e observações do scanner reconhecíveis separadamente. |

Originais autorizados e conhecimento normalizado são a base que permite reindexar. Índices textuais e vetoriais são cache derivado, com geração nova quando o modelo ou a estrutura mudar. Compare contagem, acessibilidade, exclusões e qualidade antes de ativar a nova geração. Reconcilie interrupções e trocas com estados e versões técnicas. Se a reindexação falhar, mantenha pesquisa na geração válida para itens ainda autorizados. Exclusões e desativações entram em vigor também para consultas em andamento, cache e índices anteriores. Use identificadores de exclusão/invalidação que a aplicação controla. A política de retenção e a reconciliação devem impedir reaparecimento após reindexação ou rollback.

Chaves, integridade, transações, filtros fornecidos pela aplicação e busca de candidatos são responsabilidades técnicas dos adaptadores. A autorização, o peso editorial, a relevância híbrida que represente política do produto, a vigência e a mudança de versão ativa são decisões do Rust. A primeira trilha mantém uma porta de índice e o mínimo de engines necessário. [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md).

## Grafo futuro

O grafo de conhecimento contém conceitos e relações citadas, como **técnica → mitigação → referência**. O grafo operacional contém observações e proveniência da varredura. Um vínculo, quando tiver utilidade, guarda o tipo, origem e ID do conceito ou evidência. Na apresentação, a relação contextual mantém identidade própria. A evidência de uma ocorrência vem da observação ou inferência registrada pelo scanner. A primeira busca textual não depende de grafo próprio. [ADR-003](../08-ADRs/ADR-003-Persistencia-e-Grafo.md).
