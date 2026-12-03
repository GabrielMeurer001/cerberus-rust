---
id: kn-coverage-inconclusive
title: Como interpretar Inconclusiva, Parcial e Ausência de evidências
topic: coverage
layer: official
source: Cerberus · ADR-004
version: 1.0
license: CC-BY-4.0
updated: 2026-11-18
summary: Esclarece a separação entre cobertura de leitura e avaliação de risco para evitar falsa sensação de segurança.
keywords: inconclusiva, parcial, cobertura, lacuna, lacunas, limpo, ausencia, erro, motor
---

Cobertura e avaliação são eixos independentes. Um arquivo sem detecções só recebe "Ausência de evidências detectadas" quando a leitura foi completa e os motores mínimos aplicáveis rodaram.

Se o arquivo estiver criptografado, truncado, acima do orçamento ou sem motores aplicados, a avaliação correta é "Inconclusiva" — informando exatamente o que ficou fora da análise.

Um achado forte (como correspondência específica em uma região lida) continua visível mesmo sob leitura parcial do restante do arquivo.
