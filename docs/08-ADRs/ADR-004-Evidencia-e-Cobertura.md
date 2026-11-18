---
id: ADR-004
title: Evidência, cobertura e classificação
status: provisorio
owner: deteccao
updated: 2026-11-17
---

# Evidência, cobertura e classificação

[Registro](Registro.md) · [Contratos](../03-Arquitetura/Contratos.md) · [Método de aceite](../06-Qualidade/Criterios-de-Aceite.md)

**Problema.** Um relatório vazio pode vir de uma leitura bem-sucedida, de um limite, de um formato desconhecido ou de um motor interrompido. Uma assinatura de editor, a compressão e a popularidade são contexto e podem aparecer em arquivos benignos e maliciosos.

**Decisão provisória.** Classificação e cobertura são eixos independentes. A política em Rust emite resultado e explicação a partir de evidências com versão e proveniência. Um forte achado permanece visível sob cobertura parcial. Quando inexiste evidência suficiente e a cobertura é incompleta, o resumo registra análise inconclusiva e motivo. Nenhuma ação destrutiva faz parte do primeiro scanner. ML é inferência de pesquisa até passar pelos critérios de avaliação e revisão.

**Alternativas e custos.** Um único score é simples de exibir, mas perde cobertura e causas de erro. O contrato tipado exige mais testes e mensagens, especialmente ao agregar filhos de contêiner. Corroboração precisa refletir origem independente. Contar dois motores que usam o mesmo sinal como confirmações duplica a confiança artificialmente.

**Evidência e revisão.** Integrado pp. 4, 8–10 e 16–17, Adendo pp. 8–12. Execute `DET-01` a `DET-03` antes de distribuir detecção. Ajustes na taxonomia de alertas exigem matriz de casos, análise de falso positivo e revisão dos consumidores.
