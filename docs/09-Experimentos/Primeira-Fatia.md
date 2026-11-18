---
id: EXP-01
title: Primeira fatia de análise estática
status: planejado
owner: engenharia
updated: 2026-11-17
---

# Primeira fatia de análise estática

[Roadmap](../07-Planejamento/Roadmap.md) · [Contratos](../03-Arquitetura/Contratos.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

**Pergunta.** Uma CLI pode produzir evidências verificáveis e explicar lacunas ao ler PE e ZIP benignos com worker restrito, sem extrair toda a árvore?

**Pré-requisitos.** Windows x64 de referência, fixtures autorizadas e manifesto de origem, formato esperado e SHA-256, contrato preliminar e parâmetros explícitos de orçamento. Comece em Windows 11 x64. Windows 10 depende de uma matriz de suporte. Preserve Defender ativo.

| Tarefa | Entregável e verificação |
| --- | --- |
| Definir conjunto mínimo | PE benigno de teste, ZIP simples e aninhado, sufixo incompatível, arquivo truncado e formato desconhecido. Fixar limites e casos esperados antes da execução. |
| Provar fronteira | Comparar custo de um worker serial e, se necessário, dois. Confirmar por teste que o worker só lê o objeto autorizado e que falha fica restrita ao item. |
| Provar relatório | Gerar JSON com versão, relações de contêiner, status por objeto, bytes examinados e tempo. Confirmar `inconclusiva` em lacuna sem evidência forte. |
| Preservar tempo e recuperação | Simular timeout e saturação com esperas inertes. Medir fila, latência e cancelamento. Repetir em cache frio/quente e registrar ambiente e parâmetros. |
| Revisar antes de avançar | Relacionar comandos, artefatos, baseline, limitações e evidência aos gates da F1. Adiar o segundo parser, formato ou worker concorrente se não houver melhoria observada. |

**Critério de encerramento.** Zero execução de entrada, zero acesso fora da fronteira definida, todas as fixtures com status e origem esperados e limites respeitados. Para métricas provisórias de desempenho, estabeleça baseline e registre incerteza. Se a contenção não for demonstrável, encerre o piloto em fixtures benignas e reavalie o mecanismo. O teste comprova o percurso dentro da matriz medida. Eficácia de detecção pertence à F2.

**Status.** Planejado. Artefatos serão organizados pelo [template de evidência](../99-Templates/Engenharia.md).
