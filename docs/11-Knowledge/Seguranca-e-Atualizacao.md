---
id: KN-SEC
title: Segurança e atualização do Cerberus Knowledge
status: provisorio
owner: seguranca
updated: 2026-11-17
---

# Segurança e atualização do Cerberus Knowledge

[Visão](Visao-e-Requisitos.md) · [Arquitetura e dados](Arquitetura-e-Dados.md) · [Modelo de ameaças do projeto](../04-Seguranca/Modelo-de-Ameacas.md) · [Aceite](Criterios-de-Aceite.md)

Entradas, índices, metadados, documentos recuperados e respostas do modelo atravessam fronteiras de confiança. Execute testes defensivos com documentos sintéticos e marcadores inertes. A verificação do modelo exige controles estruturais na aplicação, incluindo dados de contexto separados, limites de fonte e validação de saída. O modelo recebe somente os dados necessários e não dispõe de ferramentas de execução, rede, configuração ou quarentena.

| Risco | Controle previsto | Evidência esperada |
| --- | --- | --- |
| Instruções embutidas direcionam a resposta ou pedem ações | Tratar trechos como dados. Restringir o adaptador à geração de texto e exigir saída tipada e citações válidas. Instruções dos documentos não alteram políticas. | Fixtures com comandos fictícios, resposta degradada quando necessário e zero chamadas de ação. KN-AC06. |
| Uma coleção excluída vaza por contexto, busca, cache ou geração antiga | Autorização antes da recuperação e conferência no retorno, escopo por revisão e invalidação de cache e resultados em andamento. | Cenários de desativação, exclusão, fila concorrente e rebuild. KN-AC03, KN-AC07. |
| Conhecimento contaminado ou misturado com uma observação real | Identificar licença, procedência, publicador, nível editorial, vigência, conflitos e classe da fonte. Manter separação dos contratos de busca e de evidência. | Corpus de documentos contraditórios e fixtures de achados parciais. KN-AC02, KN-AC10. |
| Arquivo ou pacote malformado esgota a aplicação ou interfere em outra coleção | Limites de formato, tamanho, contagem e expansão. Resolver caminhos relativos dentro de staging, tratar nomes duplicados, links e referências externas como inválidos no formato inicial. Importação como dados inertes. | Casos sintéticos de manifesto inválido, volume acima do orçamento e acesso fora da coleção. KN-AC04, KN-AC05, KN-AC06. |
| Pacote oficial adulterado ou regressão de versão | Verificar confiança do publicador, assinatura, hash, formato, compatibilidade e versão antes da ativação. Usar recuperação local autorizada com trilha de auditoria. | Casos de integridade, versão antiga, interrupção e expiração. KN-AC04, KN-AC07. |
| Dados pessoais vazam por logs, pacote ou serviço de modelo | Minimizar contexto, cache e telemetria. Exportar após seleção e revisão explícitas. Manter execução local. Adaptadores externos dependeriam de decisão específica e consentimento anterior à transmissão. | Sentinelas fictícias presentes em histórico, logs e coleções privadas. Provas de ausência no tráfego e na exportação padrão. KN-AC05, KN-AC06, KN-AC10. |

A taxonomia de prompt injection orienta os cenários. A garantia depende da fronteira, dos testes e do modelo efetivamente adotado. [OWASP GenAI Security](https://genai.owasp.org/llmrisk/llm01-prompt-injection/).

## Pacote de conhecimento candidato

**Cerberus Knowledge Pack**, possível extensão `.ckpack`, é um formato aberto em avaliação. Uma primeira variante pode ser diretório com `manifest.json`, `documents/`, `metadata/` e diagramas inertes autorizados em `assets/`. O manifesto versiona `schema_version`, `id`, `version`, `title`, publicador, idiomas, licença e atribuições, compatibilidade mínima com a API e hashes por entrada. Dependências, contêiner compactado e deltas ficam sujeitos a experimentos e revisão de superfície. A primeira versão deve ser autocontida. Conteúdo ativo, scripts, código executável, macros, drivers e autorizações de sistema ficam fora do contrato.

A procedência e o estado da verificação aparecem na interface. Publicador e escopo precisam ser autorizados pela política Rust, inclusive para trocar de chave. Coleções próprias e comunitárias requerem seleção explícita. Instalação de um pacote altera somente o alvo autorizado. Licenças podem restringir cópia do original, distribuição de trechos ou reexportação. Use referência e metadados quando a republicação estiver vedada. [ADR-006](../08-ADRs/ADR-006-Pacotes-do-Knowledge.md).

## Curadoria, atualização e recuperação

**Objetivo.** Publicar versões independentes do aplicativo e impedir ativação parcial (`KN-F06`, `KN-AC04`, `KN-AC05`, `KN-AC07`). Setas representam artefatos e estados. Curadoria inclui licença, revisão de validade e fixtures de pesquisa. A validação do cliente cruza a fronteira da distribuição antes de preparar uma nova versão.

```mermaid
sequenceDiagram
    participant R as Curadoria
    participant D as Distribuição
    participant A as Aplicação Rust
    participant S as Staging local
    R->>D: Pacote revisado e manifesto assinado
    D-->>A: Manifesto e conteúdo candidato
    A->>A: Verificar confiança, hash, versão e compatibilidade
    alt Validação e preparação concluídas
        A->>S: Preparar conteúdo e índice da nova geração
        S-->>A: Geração íntegra e compatível
        A->>A: Ativar versão e registrar origem
    else Pacote rejeitado ou preparação interrompida
        A->>A: Manter geração autorizada e sinalizar falha
    end
```

Use pasta de staging e referência de ativação com versão esperada. O Rust controla efeitos, valida recuperação no reinício e verifica reexecução idempotente. Atualização diferencial é posterior à comprovação do caminho integral. Lock de versão, proteção contra regressão oferecida pelo canal e restauração local autorizada são condições diferentes. A última geração autorizada pode continuar disponível offline, com aviso de desatualização e tratamento explícito de uma fonte ou indicador expirado. Separe vigência de conceito, revisão de técnica/família, expiração de indicadores e validade de instruções por versão de Windows. [The Update Framework](https://theupdateframework.github.io/specification/latest/).
