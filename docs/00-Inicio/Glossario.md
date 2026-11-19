---
id: GLOSS
title: Glossário
status: vigente
owner: engenharia
updated: 2026-11-17
---

# Glossário

[Portal](Home.md) · [Contratos](../03-Arquitetura/Contratos.md)

| Termo | Uso no Cerberus |
| --- | --- |
| Sujeito | Arquivo observado, entrada interna ou outro objeto ao qual uma evidência se refere. |
| Objeto virtual | Entrada com ID e vínculo ao contêiner, inclusive quando seus bytes nunca são materializados em disco. |
| Observação | Fato coletado por um motor, com referência reproduzível e escopo declarado. |
| Inferência | Interpretação ou probabilidade derivada de observações, com limites explícitos. |
| Achado | Resultado da correlação versionada, que referencia evidências, cobertura e motivo. |
| Cobertura | Conjunto de superfícies previstas e examinadas com status e razões para lacunas. |
| Risco | Intensidade das evidências de ameaça, expressa pelo `Assessment` da política ([ADR-017](../08-ADRs/ADR-017-Risco-Confianca-Cobertura.md)). |
| Confiança | Grau de crédito da avaliação, derivado de aplicabilidade, calibração, concordância e cobertura; nível discreto com motivos. |
| Estágio | Etapa prevista de análise para um sujeito, com estado tipado (`completed`, `not_applicable`, `disabled`, `unavailable`, `budget_exceeded`, `failed`). |
| Perfil de análise | Conjunto de etapas pedido: rápido, inteligente, completo ou personalizado ([ADR-018](../08-ADRs/ADR-018-Roteamento-e-Fusao.md)). |
| Abstenção | Decisão de sinalizar incerteza quando cobertura ou evidências são insuficientes. |
| Release de política | Artefato versionado e verificado ou política compilada que o aplicativo usa para decidir. |
| Projeção | Representação derivada por código de aplicação, reconstruível a partir da origem declarada. |
| Baseline | Medição de referência, com corpus, ambiente, comando e versão registrados. |
| ADR | Registro de decisão arquitetural com status e condições de reavaliação. |
