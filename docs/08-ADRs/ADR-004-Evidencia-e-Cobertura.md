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

## Revisão 2026-11-18: regras YARA-X e plano mínimo completo

**Motor.** `cerberus scan --rules <regras.yar>` (também em `eval`). As regras são configuração local: compiladas no núcleo, cada arquivo num namespace próprio, e recusadas por inteiro em qualquer erro. O identificador `yara-x:regras@<12 hex>` deriva do conteúdo das fontes. O casamento roda **no worker contido** ([ADR-009](ADR-009-Contencao-do-Worker.md)), porque módulos como `pe` interpretam bytes não confiáveis; cada objeto lido (arquivo e entradas de ZIP) é examinado durante a própria leitura e registra o motor em `scanned_by` (esquema 0.5.0). No máximo 64 evidências por objeto.

**Indicadores e política 0.3.0.**

- Regra com metadado `cerberus = "malicious"` gera `malicious_pattern`, avaliado como **ameaça**.
- Qualquer outra regra que casa gera `suspicious_pattern`, avaliado como **suspeito**. Os dois valem mesmo com leitura parcial, e o sinal mais forte decide.
- O contêiner recebe a avaliação mais grave dos objetos internos; suspeita num ramo não rebaixa ameaça vinda de outro.
- "Ausência de evidências detectadas" exige leitura **completa** com `hash-list` e `yara-x` aplicados. Formato não reconhecido (`unsupported`) continua inconclusivo: regras sobre bytes de um 7z ou RAR que não abrimos não sustentam "limpo".
- ZIP armazenado sem compressão expõe o conteúdo das entradas nos próprios bytes; uma regra pode casar no ZIP e na entrada ao mesmo tempo.

**Política 0.4.0 ([ADR-012](ADR-012-Assinatura-Authenticode.md)).** Regras com `cerberus = "packing"` geram `packing_pattern`, suspeito salvo quando o mesmo objeto tem `valid_signature` (assinatura Authenticode válida, verificada no núcleo); aí vira contexto. A assinatura nunca rebaixa ameaça nem `suspicious_pattern` comum.

**Fronteira.** A validação da resposta do worker só aceita, como motor aplicado e como origem de indicador de padrão, o identificador das regras enviadas. Indicadores de hash são exclusivos do núcleo. Um worker comprometido ainda poderia omitir casamentos; o risco é o mesmo dos hashes internos.

**Custo medido** (Windows de referência, 3 regras simples, corpus de sistema): p50 de cerca de 34 ms para 62 ms por arquivo; pico de memória do worker de 13,7 MiB para 122 MiB; binário de release com 20 MiB. Dependência `yara-x` 1.23 (BSD-3-Clause) só com os módulos usados; `rsa` fixado em `0.10.0-rc.19` no lockfile, porque a versão final 0.10.0 colocou `Pkcs1v15Sign` atrás de uma feature e quebra a compilação do yara-x.

**Evidência.** `T-YARA-01`, `T-YARA-02`, `T-POL-01`, `T-POL-02`, `T-CLI-04`, `T-FUZ-02` (motor e indicador forjados), mais 254 mil execuções do fuzzer da resposta do worker sem falha. Sem regras, os corpora sintético e de sistema batem com a baseline do [EXP-01](../09-Experimentos/Primeira-Fatia.md). Com regras, as expectativas de avaliação do corpus de sistema (gravadas para "sem motores") deixam de valer e precisam ser regravadas por configuração.

**Pacote base.** O primeiro pacote de regras, sua medição de falsos positivos e os ajustes feitos estão no [EXP-04](../09-Experimentos/Pacote-de-Regras.md).
