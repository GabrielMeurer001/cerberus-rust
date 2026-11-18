---
id: ADR-004
title: Evidência, cobertura e classificação
status: provisorio
owner: deteccao
updated: 2026-11-18
---

# Evidência, cobertura e classificação

[Registro](Registro.md) · [Contratos](../03-Arquitetura/Contratos.md) · [Método de aceite](../06-Qualidade/Criterios-de-Aceite.md)

**Problema.** Um relatório vazio pode vir de uma leitura bem-sucedida, de um limite, de um formato desconhecido ou de um motor interrompido. Uma assinatura de editor, a compressão e a popularidade são contexto e podem aparecer em arquivos benignos e maliciosos.

**Decisão provisória.** Classificação e cobertura são eixos independentes. A política em Rust emite resultado e explicação a partir de evidências com versão e proveniência. Um forte achado permanece visível sob cobertura parcial. Quando inexiste evidência suficiente e a cobertura é incompleta, o resumo registra análise inconclusiva e motivo. Nenhuma ação destrutiva faz parte do primeiro scanner. ML é inferência de pesquisa até passar pelos critérios de avaliação e revisão.

**Alternativas e custos.** Um único score é simples de exibir, mas perde cobertura e causas de erro. O contrato tipado exige mais testes e mensagens, especialmente ao agregar filhos de contêiner. Corroboração precisa refletir origem independente. Contar dois motores que usam o mesmo sinal como confirmações duplica a confiança artificialmente.

**Evidência e revisão.** Integrado pp. 4, 8–10 e 16–17, Adendo pp. 8–12. Execute `DET-01` a `DET-03` antes de distribuir detecção. Ajustes na taxonomia de alertas exigem matriz de casos, análise de falso positivo e revisão dos consumidores.

## Revisão 2026-11-18: primeiro motor (lista de hashes)

**Indicador.** Evidências ganham o campo opcional `indicator` (esquema 0.4.0): `known_malicious` ou `known_benign`, emitido pelo motor `hash-list` quando o SHA-256 exato consta numa lista local versionada (`cerberus scan --hashes <lista.json>`). Lista com hash malformado, veredito desconhecido, campo extra ou o mesmo hash com vereditos opostos recusa a configuração inteira, porque cobertura parcial seria enganosa.

**Política 0.2.0.**

- `known_malicious` resulta em **ameaça identificada** mesmo com leitura parcial; o motivo informa as lacunas restantes.
- O contêiner que entrega uma ameaça também é avaliado como ameaça, apontando o objeto interno e suas evidências. Irmãos e outros arquivos não são afetados.
- `known_benign` é contexto: aparece como evidência, mas não substitui o plano mínimo nem produz "ausência de evidências".
- **Plano mínimo** para "ausência de evidências detectadas": leitura completa e os motores `hash-list` e `yara-x` aplicados. Até o YARA-X existir, objeto sem correspondência continua inconclusivo, com o motivo "plano mínimo incompleto".

**Riscos aceitos.** O hash do arquivo selecionado é calculado pelo núcleo; o de objetos internos vem do worker contido ([ADR-009](ADR-009-Contencao-do-Worker.md)) e um worker comprometido poderia forjá-lo. Hash exato não reconhece variantes; falso positivo só ocorre com lista errada, e a lista é responsabilidade de quem a fornece. Eficácia de detecção (`DET-02`, `DET-03`) segue sem medição até existir corpus local com rótulos.

**Evidência.** `T-POL-01`, `T-POL-02`, `T-HASH-01`, `T-HASH-02`, `T-CLI-03`. Sem lista carregada, as rodadas do corpus sintético e do corpus de sistema batem com a baseline do [EXP-01](../09-Experimentos/Primeira-Fatia.md): mesmos acertos, zero falsos positivos.
