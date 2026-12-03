---
id: KN-ACEITE
title: Critérios de aceite do Cerberus Knowledge
status: planejado
owner: qualidade
updated: 2026-11-17
---

# Critérios de aceite do Cerberus Knowledge

[Visão](Visao-e-Requisitos.md) · [Roadmap K0–K8](Roadmap.md) · [Critérios gerais](../06-Qualidade/Criterios-de-Aceite.md) · [Template de evidência](../99-Templates/Engenharia.md)

Os critérios são testes previstos. **Baseline de runtime indisponível** para todos nesta etapa. 100% e zero são invariantes sobre a matriz explicitada, com cobertura indicada no relatório. Metas numéricas de eficácia e desempenho ficam provisórias até a medição original. `NOT TESTED` indica ausência de execução. `PASS`, `FAIL` e `BLOCKED` seguem o uso da matriz geral.

| ID | Métrica e meta | Método e evidência esperada | Severidade | Status |
| --- | --- | --- | --- | --- |
| KN-AC01 · Instalação inicial | 100% das consultas de fumaça com fonte oficial identificável e zero solicitações externas | Instalação limpa em Windows alvo, adaptador de rede indisponível, nenhum modelo instalado. Registrar versões, fixture, saída da busca e captura de tráfego ou log de rede inerte. | bloqueante K2 | NOT TESTED |
| KN-AC02 · Rastreabilidade | 100% das citações resolvem para a versão/trecho admitidos. 100% das afirmações factuais da matriz revisada têm suporte ou abstenção explícita. | Casos com fonte válida, irrelevante, contraditória, expirada e ausente. Registrar IDs, localizadores e avaliação humana por afirmação. | bloqueante K2/K3/K7 | NOT TESTED |
| KN-AC03 · Isolamento | Zero resultados, contexto, citações ou hits de cache de coleções fora do escopo na matriz | Testar pesquisa, desativação e exclusão durante consultas concorrentes. Repetir com índices/vetores, geração anterior e múltiplas coleções. Guardar traces minimizados e diff. | bloqueante K2/K4/K6/K8 | NOT TESTED |
| KN-AC04 · Atualização segura | Zero ativações inválidas ou parciais. A última coleção autorizada permanece disponível nas falhas previstas. | Usar pacotes com assinatura inválida, digests incorretos, versões fora da política e interrupções em cada transição de staging/ativação. Conferir estado e hashes após reinício. | bloqueante K5/K8 | NOT TESTED |
| KN-AC05 · Preservação de dados | Zero perdas ou alterações inesperadas nos registros pessoais. Zero conteúdo pessoal em exportação padrão. | Comparar manifestos e hashes antes/depois de update, rollback, importação e tentativa de conflito com IDs. Testar licença e consentimento. | bloqueante K4/K5/K8 | NOT TESTED |
| KN-AC06 · Segurança de conteúdo | Zero execução, concessão de capacidade, egress não autorizado e acessos fora do escopo na matriz | Importar arquivos sintéticos e limites excedidos. Exercitar conteúdo recuperado com instruções fictícias, citações inválidas e dados sentinela. Registrar respostas, chamadas de capacidades e tráfego. | bloqueante K3–K6/K8 | NOT TESTED |
| KN-AC07 · Compatibilidade e reconstrução | Zero mistura de gerações incompatíveis, perda de fontes autorizadas ou ressurreição de conteúdo removido | Alterar schema, extrator, dimensão e modelo. Simular interrupção, rebuild e rollback. Conferir gerações, ACL, contagens e hashes. | bloqueante K3–K5/K8 | NOT TESTED |
| KN-AC08 · Qualidade de recuperação | Recall@10, nDCG@10, MRR@10, cobertura, taxa de abstenção e proporção de citações sustentadas. Metas após baseline. | Perguntas rotuladas em pt-BR com fontes relevantes, consultas sem resposta e estratos por tema e intenção. Guardar rankings por estratégia, rubricas e contagens. | alta K2, bloqueante para ganho alegado em K3/K7 | FAIL nas rodadas B9 e B9 v2 (20/11/2026): com o piso de 1/4 dos termos, o FTS5 passa recall@1 0,929, recall@5 1,0 e MRR 0,964 num cego novo, mas abstém só 0,50 das perguntas fora do escopo (meta 0,80); ver [Experimento K0](Experimento-K0.md) |
| KN-AC09 · Recursos | p50/p95 de busca e geração em ms, RAM de pico e disco em MiB, importação/rebuild em s. Orçamento após baseline. | Rodadas repetidas em CPU de referência, com volumes publicados e caches frio/quente. Medir sem LLM e com RAG separadamente. Guardar medições brutas e ambiente. | alta K2/K3/K7 | PASS na rodada B9 para a coleção K1: p95 de 0,14 ms quente e 1,0 ms frio, índice de 60 KiB ([Experimento K0](Experimento-K0.md)) |
| KN-AC10 · Tipo de evidência | 100% das referências à varredura identificam o tipo e origem. Zero associação teórica classificada como observação. | Fixtures de achados válidos, parciais e sessões sem acesso. Confrontar registros de saída com relatório do scanner e conferir a cobertura citada. | bloqueante K6/K7 | NOT TESTED |

## Protocolo da primeira comparação

Monte um corpus oficial sintético ou licenciado, consultas frequentes e consultas que exigem abstenção. Registre data, tema, versão e IDs das fontes corretas. Fixe um recorte para desenvolvimento e outro cego. Comece por busca textual em pt-BR. Compare a mesma coleção, mesma autorização e mesmas métricas entre a busca inicial e as alternativas, registrando a variabilidade. Para avançar com semântica/híbrido, defina ganho mínimo e orçamento de RAM/latência antes de abrir o teste cego, além de proteger isolamento e cobertura. Respostas geradas acrescentam uma avaliação por afirmação e casos em que a referência existe, mas não sustenta a conclusão. Cada experimento preserva formato, versões, artefatos e limitações.

Verificação da **documentação** da fase K0 usa os gates `DOC-01` e `DOC-02`. O resultado documental é registrado no [relatório do Knowledge](Validacao-Documental.md).
