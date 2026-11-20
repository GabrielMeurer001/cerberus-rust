---
id: STUDIO-ENTREGA
title: Roadmap, migração e aceite
status: planejado
owner: engenharia
updated: 2026-11-19
---

# Roadmap, migração e aceite

[Dossiê](Studio.md) · [Critérios canônicos](../06-Qualidade/Criterios-de-Aceite.md) · [Classes de risco](../governance/PR_REVIEW_POLICY.md)

## Sequência de entrega

| Etapa e custo relativo | Dependência e entrega | Evidência para avançar ou recuar |
| --- | --- | --- |
| Imediata, R0 | Dossiê, inventário com origem, diagramas, schemas, exemplos e decisões propostas | Navegação válida, exemplos positivos e negativos por família, divergências documentadas e 15 entregáveis identificados. |
| Fundação, baixo | Proposta separada de catálogo **em leitura**. Selecionar cópias de manifesto e resultado G1 e apresentar compatibilidade, proveniência e pontos de operação disponíveis. | Aceitar fixture nativa compatível, explicar rejeição por feature/hash e abrir um agregado sem oferecer simulação arbitrária. Desktop funciona sem Python e sem mudar modelos ativos. Desabilitar a entrada do Studio restaura a experiência anterior. |
| Curto prazo, médio | Após paridade de leitura, persistir snapshots e revisões, ativar explicitamente, restaurar padrões e exportar relatórios básicos. Acrescentar preferências visuais independentes. | Paridade rápido × percurso antigo, leitura de histórico legado, recuperação de falha, concorrência e restauração. Exigir DB-01 e AR-01 no novo escopo. |
| Curto prazo, médio a alto | Após resolução de perfis, DAG em lista, orçamento e Benchmark/Risk. Primeiro adaptador externo em fatia R4 separada. | Rejeitar ciclos e portas incompatíveis. Timeout e cancelamento preservam estado parcial. Gates COV-01, PERF-01, ML-01 a ML-03, TOOL-01 e GAME-01 conforme a entrega. |
| Avançado, alto e variável | Canvas após paridade com lista. Knowledge, GPU, térmica, fusão e laboratório isolado após evidência própria. | Usar gates K0–K8, FUS-01 ou revisão R4 conforme a capacidade. Desativar isoladamente componente experimental diante de regressão. |

A implementação de importadores de bytes não confiáveis exige revisão R3. Alterar núcleo, IPC ou isolamento exige R4, ADR e revisão humana. Uma interface de configuração não promove um componente que ainda esteja em shadow. [ADR de ML](../08-ADRs/ADR-015-Classificador-Estatico.md).

## Estratégia de migração e teste

1. Adaptar cópias imutáveis dos formatos legados. Verificar round-trip, major desconhecido, importação repetida, truncamento, divergência de hash e referências ausentes. Casos de ensaio usam fixtures inofensivas. O relatório legado abre mesmo sem snapshot. Nunca atribuir ao passado o perfil ativo hoje.
2. Construir a revisão inicial do perfil rápido com valores efetivos atuais. Comparar nos mesmos objetos avaliação, indicadores, cobertura e lacunas entre o percurso original e o resolvido. Usar identificadores normalizados somente para campos transitórios, como horário.
3. Migrar uma cópia do histórico com backup verificado. Injetar interrupção e disco cheio entre staging, publicação do artefato e commit. Reabrir, reconciliar órfãos, testar duas ativações com a mesma revisão esperada e restaurar backup em diretório limpo. Exigir paridade memória × SQLite e revisão semântica do schema conforme DB-01.
4. No DAG, testar sequência, bifurcação, junção, ciclos, tipo de porta, estágio ausente e cancelamento. Verificar que um cache de outra revisão não supre evidência. Conferir a experiência básica com componente opcional indisponível e a reprodução pelo snapshot em instalação compatível.
5. Exercitar teclado, leitor de tela, foco, movimento reduzido e contraste no WebView2. Abrir cada projeção de relatório e conferir as limitações, a origem das evidências e o estado de confiança. Reprovar exportação que omita informação obrigatória.

Interromper a migração diante de divergência de decisão ou cobertura, referência publicada sem artefato ou perda de acesso ao legado. Reabrir o caminho anterior e manter cópia e evidências para diagnóstico. Mudança estrutural é proposta à parte, com classe de risco e plano de reversão próprios.

## Medições e simulação

Para comparar modelos, fixar corpus, split temporal, população, versão do extrator, calibração e unidade de análise. Excluir interseção com treino e preservar o teste selado. Para `n` benignos e `m` maliciosos elegíveis, mostrar FP/n, TP/m, contagens, prevalência e intervalo de incerteza. Informar abstenções fora desses denominadores. Subgrupo sem denominador fica indisponível. Comparar divergência entre modelos somente nos mesmos itens identificáveis.

A simulação usa scores rotulados autorizados ou contagens verificadas para limiares específicos. Com scores, variar o limiar no split de ajuste e recalcular TP, FP, TN e FN. Para curvas, usar pares de recall e precisão ou TPR e FPR derivados de pontos válidos. Agregado isolado só autoriza exibir seus pontos de operação publicados. Mudança de limiar exige recalcular métricas de decisão. Mudança de backend exige paridade numérica e nova medição operacional. Alterar mascote conserva a comparação. Guardar a medição histórica e expor a razão da incompatibilidade.

Para desempenho, repetir ao menos cinco rodadas na mesma máquina e corpus com cache frio e quente. Registrar configuração, versões, população, latência p50/p95, throughput e pico de memória. Usar o limite de regressão vigente em PERF-01. Medir impacto no jogo separadamente no [Gaming Benchmark](../09-Experimentos/Gaming-Benchmark.md).

## Decisões candidatas e riscos

| Decisão proposta | Risco ou custo dominante | Condição de revisão |
| --- | --- | --- |
| Catálogo local separado com artefatos imutáveis | Crescimento em disco e backups incompletos | Medir espaço por revisão e demonstrar restauração e reconciliação antes de ativar. |
| Reusar o avaliador nativo e importar resultados concluídos | Formatos externos podem ser incompatíveis, com licença ou treino incertos | Catalogar com motivo, bloquear ativação incompatível e distribuir somente com direitos confirmados. |
| Um adaptador revisado por ferramenta | Manutenção por versão, quebras de esquema e custo de contenção | Fixar versão, testar falha e repetir aceite a cada mudança relevante. |
| Lista antes de canvas e CPU como base | Custo de UX e variação de hardware | Manter controles acessíveis e medir ganho, bundle, consumo e compatibilidade antes de ampliar. |
| Fonte e política referenciadas por revisão | Métricas antigas ou informação não confiável podem parecer evidência atual | Vincular benchmark, calibração e citações ao escopo efetivo. Indicar lacunas na interface e em toda exportação. |

As escolhas do Studio permanecem **planejadas**. Abrir decisão arquitetural própria quando a fatia mudar persistência, contratos ou fronteira de confiança. Orçamentos de hardware e prazos absolutos dependem de medições.

## Registro de verificação

| Controle em 19/11/2026 | Estado | Resultado e reprodução |
| --- | --- | --- |
| DOC-01, estrutura | PASS | Na raiz, `python tools/validar_documentacao.py` encontrou 71 notas alcançáveis, 679 links locais e zero erros nesta árvore de trabalho. |
| Contrato documental v1 | PASS | Python com `jsonschema.Draft202012Validator.check_schema` aceitou o esquema. O validador aceitou os 11 exemplos e rejeitou os 11 controles negativos no campo previsto. A substituição por família está descrita em Contratos. |
| Diagramas do Studio | PASS | Mermaid CLI 11.12.0 renderizou os dois blocos de Arquitetura com Edge, em diretório temporário. Cada saída foi lida como XML com elemento raiz SVG. |

A verificação R0 cobre documentação e fixtures de contrato. Os gates de produto, incluindo DB-01 do futuro catálogo, contenção, migração real, acessibilidade do editor e benchmarks do Studio, estão **NOT TESTED** nesta entrega documental. Cada etapa acima identifica o experimento necessário para promoção.

**Andamento da Fundação (20/11/2026).** A leitura em Rust está entregue: `src/studio.rs` monta documentos `model` e `tool` a partir dos manifestos e do relatório G1, com SHA-256 de cada arquivo de origem e o efeito da política (shadow ou decide) vindo do núcleo; a CLI expõe `cerberus studio catalog` e o desktop, o comando `studio_catalog`. O frontend junta esses documentos ao catálogo local pelo mesmo `mergeDocuments`, que valida o schema. Ficam de fora documentos `benchmark` (os arquivos atuais não fixam o corpus) e a persistência, que depende da aprovação do [ADR-019](../08-ADRs/ADR-019-Catalogo-e-Snapshots-do-Studio.md) (`T-STU-01`).
