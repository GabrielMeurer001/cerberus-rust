---
id: ARQ-HIBRIDA
title: Arquitetura híbrida de detecção e investigação
status: provisorio
owner: arquitetura
updated: 2026-11-19
---

# Arquitetura híbrida de detecção e investigação

[Portal](../00-Inicio/Home.md) · [Plano](../07-Planejamento/Plano-Arquitetura-Hibrida.md) · [Camadas](../02-Pesquisa/Camadas-de-Deteccao.md) · [Modelos](../02-Pesquisa/Modelos-Especializados.md) · [ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md) · [ADR-017](../08-ADRs/ADR-017-Risco-Confianca-Cobertura.md) · [ADR-018](../08-ADRs/ADR-018-Roteamento-e-Fusao.md) · [Contratos](Contratos.md)

O Cerberus deixa de depender só de hash, regras e um classificador. Ele passa a combinar seis camadas de evidência, com prioridade para executáveis Windows ligados a jogos: launchers, instaladores, DLLs e mods. A proposta parte do PDF "Binary Inspector" (Vol. 04) e de um brief do mantenedor de 19/11/2026. Ela foi revisada contra o código real. Onde a evidência contradiz a proposta, este documento registra a contestação.

**Princípios que não mudam.**
- A decisão fica numa política determinística em Rust. O banco não decide ([ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md)).
- Nenhuma entrada é executada no host ([ADR-002](../08-ADRs/ADR-002-Nucleo-e-fronteiras.md)). Todo parser e toda ferramenta externa rodam contidos ([ADR-009](../08-ADRs/ADR-009-Contencao-do-Worker.md)).
- O ML sozinho chega no máximo a `Suspicious` e nunca rebaixa hash ou YARA ([ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md)).
- **Um arquivo que não pôde ser analisado por completo não é considerado seguro só porque nada foi encontrado.** Compactação, ofuscação, entropia alta ou falta de assinatura não provam malware.

## 1. Diagnóstico do estado atual (19/11/2026)

| Camada | O que existe | Onde | Lacunas |
| --- | --- | --- | --- |
| 1 Determinística | Formato por assinatura conferido com a extensão; lista de hashes; Authenticode offline no objeto de topo; PE com goblin 0.10; YARA-X com regras próprias (inclusive de empacotamento); ZIP, 7z e RAR com `parent_id`, SHA-256 por filho e orçamento (profundidade 3, 10 mil entradas, 256 MiB expandidos) | `src/parsers/`, `src/signature.rs`, `rules/cerberus-base.yar`, `src/domain/budget.rs` | `PeInfo` no relatório não traz entropia, exports, recursos, overlay, .NET nem anomalias. Esses dados existem só no vetor do ML (`src/parsers/pe_features.rs`). MSI, Inno Setup e NSIS não são lidos (D-05). As lacunas são texto livre, sem motivo tipado. |
| 2 ML | G1 LightGBM em shadow (`models/lgbm-ember2024-g1/`, `cerberus-lgbm/1`); avaliador de árvores em Rust no núcleo; LR, RF e LightGBM treinados no lab; trava de vazamento | `src/engines/ml.rs`, `lab/` | TPR de 92,4% a FPR de 0,1% na validação, mas só 7% do challenge set no limiar operacional ([EXP-07](../09-Experimentos/Modelos-Externos.md)). Domínio só Win64: PE32 vira abstenção e .NET fica fora. G2 a G6 (XGBoost, CatBoost, MLP, SHAP, ONNX, GNN) previstos e não executados. Optuna é dependência sem uso. `ML-01` a `ML-03` estão BLOCKED. |
| 3 Engenharia reversa | Nada | — | O worker só executa o próprio binário e tem `ActiveProcessLimit = 1` (`src/worker/sandbox.rs`). Ferramenta externa exige caminho contido novo ([ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md)). |
| 4 Emulação | Nada | — | Pesquisa em [Camadas](../02-Pesquisa/Camadas-de-Deteccao.md). |
| 5 Dinâmica | Fora do produto (D-14) | P3 no [roadmap](../07-Planejamento/Roadmap.md) | Exige laboratório dedicado. |
| 6 LLM e RAG | Planejamento K0 | [Knowledge](../11-Knowledge/Roadmap.md) | Congelado até a F2. Plano aprovado: Ollama externo com Foundation-Sec-8B. |

## 2. Arquitetura em camadas

```mermaid
flowchart TD
    A[Arquivo ou pasta<br/>somente leitura + SHA-256] --> L1[Camada 1 · Núcleo e worker LPAC<br/>formato, hash, assinatura, PE, YARA-X, contêineres]
    L1 --> L2[Camada 2 · ML no núcleo<br/>score calibrado, domínio e abstenção]
    L1 --> R{Roteador determinístico<br/>perfil, sinais, cobertura, orçamento}
    L2 --> R
    R -->|inteligente ou completo| L3[Camada 3 · Ferramentas contidas<br/>DiE, capa, FLOSS]
    R -->|experimental| L4[Camada 4 · Emulação contida<br/>Speakeasy]
    L3 --> P
    L4 -->|dumps voltam como novos objetos| L1
    L5[Camada 5 · Relatório de laboratório<br/>CAPE dedicado, importado com autorização] -.-> P
    L1 --> P[Política em Rust<br/>risco, confiança, cobertura e fusão]
    L2 --> P
    P --> REL[Relatório versionado]
    REL --> L6[Camada 6 · LLM explicativa<br/>sem autoridade, sem ferramentas]
```

| Camada | Papel | Executa onde | Saída | Autoridade |
| --- | --- | --- | --- | --- |
| 1 | Fatos estruturais e assinaturas | worker LPAC e núcleo | observações e indicadores | decide pela política |
| 2 | Previsão estatística | núcleo (modelo nunca vai ao worker) | score, faixa, abstenção | no máximo `Suspicious` |
| 3 | Caracterização e capacidades | processo por ferramenta, perfil AppContainer próprio | observações sem indicador até medir FP | em shadow até aprovação |
| 4 | Revelar código empacotado | processo contido, sem rede | traço de API e dumps reanalisados pela camada 1 | experimental |
| 5 | Comportamento observado | fora do host do usuário | relatório importado com escopo e duração | só contexto |
| 6 | Explicar e apontar contradições | Ollama externo, opcional | texto com citações de evidência | nenhuma |

## 3. Risco, confiança e cobertura

As três dimensões ficam separadas no relatório ([ADR-017](../08-ADRs/ADR-017-Risco-Confianca-Cobertura.md)).

- **Risco** é a intensidade das evidências de ameaça. Sai dos indicadores interpretados pela política (`Assessment`). Não muda de natureza.
- **Confiança** é o quanto a avaliação merece crédito. Uma regra em Rust a deriva de quatro fatores: aplicabilidade de cada detector (domínio do modelo, esquema de features, versão da ferramenta), calibração validada, concordância entre detectores independentes e cobertura. Sai como nível discreto (`alta`, `media`, `baixa`) com os motivos, nunca como número inventado.
- **Cobertura** é o que foi efetivamente examinado. Não é uma porcentagem única: é a lista de estágios previstos para o formato, cada um com estado e contagens.

| Formato | Estágios previstos e contagens |
| --- | --- |
| PE | cabeçalhos lidos; seções lidas pelo YARA (bytes/total); recursos enumerados (n); overlay examinado (bytes); assinatura verificada; vetor do ML (sim/abstenção); ferramentas do perfil |
| ZIP, 7z, RAR | entradas examinadas/declaradas; bytes expandidos/declarados; profundidade atingida; entradas cifradas (n) |
| Desconhecido | identificação tentada; hash consultado |

Estados de estágio: `completed`, `not_applicable`, `disabled`, `unavailable`, `budget_exceeded`, `failed`. Categorias de evidência:

| Categoria | Exemplo | Representação |
| --- | --- | --- |
| Evidência observada | regra casou, hash conhecido | `Observation` com indicador |
| Capacidade inferida | capa achou padrão de injeção | `Inference` de origem `capa` |
| Previsão estatística | score do LightGBM | `Inference` com `ml_score` |
| Desconhecido | campo ausente no formato | ausência explícita no estágio |
| Etapa não executada | perfil rápido sem DiE | estágio `disabled` ou `not_applicable` |
| Falha de ferramenta | JSON truncado, prazo | estágio `failed` com detalhe |
| Conteúdo inacessível | cifrado, orçamento | `read_status` e lacuna |

Uma etapa omitida nunca conta como resultado negativo. Estágio `failed` ou `budget_exceeded` em etapa exigida pelo perfil reduz a confiança.

## 4. Orquestração adaptativa

Perfis ([ADR-018](../08-ADRs/ADR-018-Roteamento-e-Fusao.md)):

| Perfil | Execução |
| --- | --- |
| Rápido | Camada 1 e o modelo carregado. É o comportamento atual. |
| Inteligente | Rápido mais camada 3 quando um gatilho dispara. |
| Completo | Todas as etapas estáticas compatíveis e instaladas, dentro do orçamento. |
| Personalizado | O usuário escolhe ferramentas e limites. Etapas indisponíveis aparecem no relatório. |

Gatilhos do perfil inteligente, avaliados em Rust: sinais de empacotamento (regra de packing, seção com entropia acima do limiar, poucos imports, DiE indicando protetor); score do ML na faixa de revisão ou abstenção; divergência entre detectores; lacuna de cobertura; formato com ferramenta compatível; ferramenta instalada e orçamento disponível. Emulação e dinâmica nunca disparam pelo roteador: a emulação exige perfil explícito e a dinâmica, autorização por execução.

## 5. Fusão de evidências

Hoje a fusão é a própria política: cada indicador tem efeito definido, o pior filho sobe para o contêiner e o ML não decide. A evolução fica no [ADR-018](../08-ADRs/ADR-018-Roteamento-e-Fusao.md):

- Média de probabilidades está fora: detectores estáticos são correlacionados.
- Um meta-modelo só entra com previsões **fora da amostra** de pelo menos dois detectores próprios calibrados, na mesma população, com máscara de ausência por detector. Modelos externos que viram os dados de ajuste ficam fora ([EXP-07](../09-Experimentos/Modelos-Externos.md)).
- A saída do meta-modelo é mais uma `Inference`, sujeita ao mesmo teto do ML. Ela tem faixa inconclusiva e não aciona ação automática.
- Todo achado lista as evidências que o sustentaram (`evidence_refs`), inclusive as do meta-modelo.

## 6. Contratos entre Python e Rust

| Artefato | Estado | Contrato |
| --- | --- | --- |
| Vetor de features | existe | `FEATURE_SCHEMA_VERSION` em `pe_features.rs` e `lab/configs/feature_contract.json`; colunas ausentes como `NaN` |
| Modelo | existe | `cerberus-lgbm/1`: texto do LightGBM 4 e manifesto com SHA-256 e limiar |
| Modelo calibrado | proposto | `cerberus-model/2`: calibrador (tabela isotônica ou Venn–Abers), limiar baixo e alto, domínio (`pe64`, `pe32`, `dotnet`), digest do `training_scope`, métricas de validação e versão do lab |
| Paridade | existe para features | goldens Python/Rust por modelo e por calibrador, tolerância declarada antes do teste |
| Saída de ferramenta | proposto | JSON com versão da ferramenta e do esquema, validado em Rust antes de virar evidência; texto do binário sempre escapado |
| Formatos aceitos | regra | texto do LightGBM, JSON e tabelas numéricas. Pickle e joblib são recusados. ONNX só se G3 ou G6 justificarem o `ort` |

O treino continua em Python no `lab/`. O produto executa em Rust e nunca carrega Python.

## 7. Segurança da própria arquitetura

- Todo conteúdo analisado é dado não confiável, inclusive strings recuperadas, saída de ferramenta e texto gerado pela LLM.
- O arquivo original é aberto só para leitura. Ferramentas recebem cópia na pasta privada do próprio contêiner, apagada ao final.
- Cada ferramenta tem perfil AppContainer próprio, ACL só na pasta dela, Job Object com memória e número de processos, prazo, saída limitada e manifesto com SHA-256 conferido antes de cada execução ([ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md)).
- Limites de tempo, memória, tamanho, profundidade e expansão continuam no `Budget`. Bombas de descompressão já são cortadas pelo orçamento de expansão.
- Modelos e ferramentas baixados só valem com hash fixado em manifesto revisado.
- A LLM recebe evidências como dados citados, sem ferramentas e sem poder de alterar o relatório. Instruções vindas do binário são ignoradas e testadas num corpus de injeção (`LLM-01`).

As ameaças novas estão no [modelo de ameaças](../04-Seguranca/Modelo-de-Ameacas.md).
