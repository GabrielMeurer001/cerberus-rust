---
id: ARQ
title: Arquitetura inicial
status: provisorio
owner: arquitetura
updated: 2026-11-17
---

# Arquitetura inicial

[Portal](../00-Inicio/Home.md) · [Contratos](Contratos.md) · [Ameaças](../04-Seguranca/Modelo-de-Ameacas.md) · [ADRs](../08-ADRs/Registro.md)

## Contexto C4

**Objetivo.** Delimitar o scanner e seus atores no caso sob demanda (`R-01`, `R-06`, `SEC-02`). A borda do sistema é o Cerberus. O usuário escolhe o escopo e recebe relatório. Arquivos e manifestos externos cruzam a borda como entrada sujeita a validação. O protótipo funciona offline. Inacessibilidade de entrada gera lacuna. Falha no canal de atualização mantém a última versão verificada conforme política de expiração.

```mermaid
flowchart LR
    U["Pessoa usuária"] -->|Seleção local| C["Cerberus no Windows"]
    C -->|Relatório e cobertura| U
    FS["Sistema de arquivos Windows"] -->|Bytes e metadados| C
    DIST["Distribuição oficial futura"] -.->|Pacote sujeito a verificação| C
```

## Processos C4 e fronteiras

**Objetivo.** Mostrar quais componentes precisam de isolamento (`R-03`, `SEC-01`, `DB-01`). Caixas nos subgrafos são processos ou serviços do SO. O núcleo, scheduler e CLI começam no mesmo processo. A seta para worker representa canal tipado com entradas de leitura vinculadas à sessão. A seta de retorno cruza fronteira de confiança com resultado limitado e validado. O store pertence à aplicação e fica fora do alcance do worker. IPC local futuro entre UI, broker e worker deve confirmar a instância e identidade esperadas, com ACL e conjunto fechado de mensagens.

```mermaid
flowchart LR
    subgraph Host["Contexto local da conta"]
        CLI["Processo CLI e núcleo Rust"]
        STORE["Relatório local ou adaptador de persistência"]
        CLI -->|Lote decidido pela aplicação| STORE
    end
    subgraph Limite["Contexto restrito e validado"]
        P["Processo de parsing e análise"]
    end
    B["Arquivos selecionados"] -->|Leitura controlada| P
    CLI -->|Trabalho e orçamento| P
    P -->|Resposta tipada ou falha| CLI
```

O processo restrito fica sem acesso à rede, ao banco ou às credenciais. I/O privilegiado futuro exige ADR próprio. Timeout, erro de protocolo ou saída do worker encerram o trabalho afetado, preservam o orçamento e registram cobertura. A falha de storage bloqueia publicação durável e a sessão informa a falha.

## Componentes e fluxo de dados

**Objetivo.** Manter coordenação, fatos e política separados (`R-02`, `R-04`, `R-05`). Setas indicam dependência de dados. O orquestrador captura versão da política e define seleção, cotas e cancelamento. Normalização valida forma, identidade e proveniência. Correlação deriva avaliações em Rust. O adaptador persiste fatos e saídas já decididas. O projetor aplica relações explícitas após confirmação do lote.

```mermaid
flowchart TD
    D["Descoberta por escopo e identidade"] --> Q["Agendamento com orçamento"]
    Q --> W["Worker e adaptadores de formato"]
    W --> N["Normalização e validação"]
    N --> C["Política e correlação em Rust"]
    C --> R["Relatório da aplicação"]
    C --> S["Porta de gravação durável futura"]
    S -->|Lote confirmado| G["Projeção de relações em Rust"]
    G -->|Snapshot e deltas| U["Consumidor futuro"]
```

A fila carrega descritores, com limite de itens e orçamento em bytes. Sem paralelismo, começar com execução sequencial. Quando houver concorrência, produtor espera se a fila estiver cheia. Cancelamento é cooperativo com prazo externo para o worker e estado final distinto. Progresso pode ser agregado. Toda perda de evidência se torna lacuna observável. Sem recursos, a sessão não continua como se tivesse coberto o restante.

## Sequência de varredura e análise por formato

**Objetivo.** Validar fluxo de PE e ZIP e o resultado de falhas (`EXP-01`, `AR-01`, `DET-01`). O pedido vincula handle/identidade à sessão, e o worker processa magic bytes, consistência, metadados e entradas virtuais selecionadas. Valide limites efetivos de leitura e expansão antes de cada passo. YARA-X e hash são adaptadores candidatos posteriores ao contrato, sob orçamentos independentes.

```mermaid
sequenceDiagram
    participant U as CLI
    participant A as Aplicação
    participant W as Worker restrito
    participant R as Relatório
    U->>A: Escopo e perfil
    A->>W: Leitura aprovada e orçamento
    alt Parse válido
        W-->>A: Tipo, objetos, observações e cobertura
    else Erro, limite, cancelamento ou tipo desconhecido
        W-->>A: Razão e cobertura disponível
    end
    A->>A: Validar e aplicar política versionada
    A->>R: Publicar evidências e limitações
    R-->>U: Resultado e origem
```

## Sequência do grafo durável

**Objetivo.** Reconciliar consumidores sem transformar proximidade temporal em causalidade (`AR-04`). O projetor gera uma visão a partir de lotes confirmados, com cursor próprio. Cliente inicia com snapshot e watermark. Repetição é idempotente. Lacuna ou versão incompatível exige novo snapshot.

```mermaid
sequenceDiagram
    participant A as Aplicação
    participant S as Store
    participant G as Projetor
    participant U as Cliente de grafo
    A->>S: Lote já decidido, versão esperada
    S-->>A: Commit e cursor
    A->>G: Lote confirmado
    G-->>U: Delta numerado
    opt Lacuna ou sessão retomada
        U->>G: Pedir snapshot
        G-->>U: Snapshot com watermark
    end
```

## Atualização e dados de pesquisa

**Objetivo.** Proteger a fronteira de confiança dos artefatos e manter feedback fora da autoridade de detecção (`SEC-03`, `ML-01`). Setas representam fluxo de dados. O laboratório recebe apenas dados consentidos e minimizados. Artefato sem política compatível, identidade, integridade ou versão aceitável fica fora da ativação. Em caso de atualização interrompida, use a última release íntegra e autorizada ou sinalize degradação.

```mermaid
flowchart LR
    subgraph Local["Aplicação local"]
        H["Evidência e feedback não adjudicado"]
        E["Exportação consentida e minimizada"]
        V["Verificador e ativação versionada"]
        H --> E
    end
    subgraph Pesquisa["Ambiente de pesquisa separado"]
        L["Corpus com revisão e splits"]
        T["Treino e avaliação cega"]
        L --> T
    end
    E --> L
    T -->|Após aceite| P["Release assinada"]
    P -->|Manifesto e artefatos| V
```

Persistência operacional, cache, grafo, datasets e artefatos possuem ciclos de vida diferentes. A aplicação decide escopo de cache e invalidação. Use versão do motor, regra, modelo, política, esquema e cobertura ao reaproveitar resultados. A comparação das engines está em [EXP-02](../09-Experimentos/Benchmark-de-Persistencia.md).
