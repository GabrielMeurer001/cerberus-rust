---
id: STUDIO-CONTRATOS
title: Contratos de intercâmbio v1
status: planejado
owner: engenharia
updated: 2026-11-19
---

# Contratos de intercâmbio v1

[Dossiê](Studio.md) · [JSON Schema 2020-12](studio-v1.schema.json) · [Exemplos válidos](exemplos-v1.json) · [Casos de rejeição](rejeicoes-v1.json)

O esquema descreve **propostas de documentos de intercâmbio**. Cada elemento do arquivo de exemplos é um documento independente. IDs e hashes são sintéticos. Os exemplos demonstram estrutura e não compõem um pacote instalável. Para reproduzir um caso negativo, substitua em `spec` o campo indicado no arquivo de rejeições pelo valor informado para o mesmo `kind`. O motivo acompanha o caso.

## Identidade e compatibilidade

`kind` discrimina a família. `schema_version` seleciona o leitor. `id` e `revision` identificam uma revisão imutável. `presentation` contém textos e recursos visuais locais. `spec` contém a configuração específica. O importador seleciona o leitor antes de interpretar o restante do documento. Uma versão desconhecida permanece inativa, com diagnóstico. Migrar uma cópia preserva o original.

O digest da referência de pacote verifica os bytes exatos do recurso recebido. A impressão digital analítica identifica o conjunto efetivo de componentes, versões de extratores, política, limites e opções de execução. Excluir dessa segunda identidade as coordenadas do editor, os nomes de exibição e a identidade visual. Antes de interoperar entre CLI, desktop e Lab, fixar vetores de conformidade para a serialização determinística da configuração resolvida. Uma revisão puramente visual mantém a identidade analítica.

| Família | Validação estrutural ilustrada | Validação semântica no Rust antes de usar |
| --- | --- | --- |
| Modelo | Manifesto nativo referenciado, hash do booster, features, população, origem, licença e calibração | Conferir bytes e paridade com o avaliador nativo. Vínculo de Lab ausente deixa métricas desconhecidas. Licença desconhecida impede redistribuição. |
| Ferramenta e plugin | Adaptador e esquema de saída fixados, capacidades enumeradas e limites positivos | Resolver adaptador conhecido, verificar origem e compatibilidade do binário e aplicar permissões efetivas. |
| Pipeline | Nós e conexões tipados, predicados fechados, timeout e política de falha | Rejeitar ID duplicado, ciclo, extremidade ausente, tipo incompatível ou custo superior aos limites obrigatórios. Salvar layout como preferência visual separada. |
| Perfil e recursos | Pipeline, política e orçamento fixados, CPU, RAM, prioridade, paralelismo, cache, disco e backend | Resolver o fechamento das referências. Recusar requisito obrigatório ausente. Mostrar recurso opcional indisponível. |
| Política | Calibração, limiares, abstenção e estratégia de fusão | Validar ordem dos limiares, aplicabilidade, shadow mode e teto da classificação. |
| Fonte Knowledge | Hash da fonte, autorização declarada, licença, extrator, embedding e parâmetros de recuperação | Confirmar autorização localmente e invalidar o índice quando fonte, extrator ou embedding mudar. |
| Template | Formato e seções adicionais enumerados | O renderizador inclui configuração, limitações, cobertura, confiança e proveniência. Formato incapaz de preservar esses dados exige projeção com metadados associados. |
| Tema | Tokens de cor, fonte local, densidade, som e movimento | Validar contraste, orçamento de imagens e tipografia disponível. Preferência de movimento reduzido prevalece. |
| Benchmark | Snapshot analítico, corpus, split, população, execução, ambiente, calibração e pontos de operação | Conferir denominadores e compatibilidade antes de comparar. O exemplo cobre classificação binária com as duas classes presentes. Corpus só benigno exige avaliação específica de FP com TPR indisponível. |

## Leitura dos formatos atuais

O adaptador liga o manifesto nativo ao **arquivo real** do booster por digest. Conserva `feature_schema_version`, o formato e o limiar originais. Um registro sem informações suficientes pode aparecer no inventário como incompleto. A fase de ativação exige campos e referências resolvidos. O Studio lê cópias selecionadas de resultados finalizados sem consultar o banco de rastreamento do Lab em atividade.

No relatório G1, preservar a distinção entre `val_metrics`, `threshold_split_raw` e `threshold_split_calibrated`. Cada ponto conserva o split, o método de calibração e os denominadores do bloco original. Ligar um benchmark a um modelo exige proveniência verificável. A proximidade de dois arquivos numa pasta não demonstra que os resultados se aplicam ao perfil inteiro.

Para a futura extensão aditiva do `ScanReport`, o consumidor resolve a referência opcional de snapshot, lê os estágios gravados por objeto e busca benchmarks pela identidade e pelo escopo medido. Uma medição de modelo isolado deve ser rotulada como tal. Falta de snapshot, de versão de ferramenta ou de benchmark é exibida separadamente.
