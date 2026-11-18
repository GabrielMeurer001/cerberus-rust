---
id: CATALOGO-TESTES
title: Catálogo de testes
status: vigente
owner: qualidade
updated: 2026-11-17
---

# Catálogo de testes

[Portal](../00-Inicio/Home.md) · [Aceite](Criterios-de-Aceite.md) · [Skill de testes](../../.agents/skills/cerberus-test-design/SKILL.md)

Cada teste tem um propósito e cresce por casos. Antes de criar um ID, procure aqui um propósito que já cubra o comportamento. Níveis: N0 contrato, N1 formato válido, N2 entrada quebrada e limites, N3 CLI ponta a ponta, N4 worker e isolamento, N5 corpus no ledger. Status: `active`, `planned`, `retired`.

| ID | Nível | Propósito | Critério | Fixtures | Casos | Status |
| --- | --- | --- | --- | --- | --- | --- |
| T-CTR-01 | N0 | O relatório sobrevive a serialização e leitura sem perder campos. | AR-01 | geradas no teste | 4 | active |
| T-CTR-02 | N0 | Relatório com versão major incompatível é recusado com erro explícito; minor anterior continua legível. | AR-01 | geradas no teste | 4 | active |
| T-POL-01 | N0 | Classificação respeita cobertura: sem evidência e cobertura incompleta resulta em inconclusiva. | DET-01 | geradas no teste | 3 | active |
| T-CLI-01 | N3 | `cerberus scan` produz JSON válido com identidade, formato e status por arquivo. | AR-01, DET-01 | geradas no teste | 6 | active |
| T-CLI-02 | N3 | `cerberus eval` grava rodadas sem sobrescrever e `eval compare` sinaliza regressão pelo código de saída. | PERF-01 | `corpus/manifest.json` sintético | 5 | active |
| T-PE-01 | N1 | PE válido tem cabeçalhos, seções e imports reconhecidos. | DET-01 | PE mínimo sintético e binário do próprio Cerberus | 3 | active |
| T-PE-02 | N2 | PE truncado, inconsistente ou acima do orçamento gera status de leitura e lacuna, nunca pânico. | SEC-01, DET-01 | PE mínimo sintético corrompido e binário do próprio Cerberus | 5 | active |
| T-ZIP-01 | N1 | ZIP válido tem entradas enumeradas em memória, sem gravar em disco, com IDs distintos (inclusive nomes repetidos) e formato de cada entrada. | DET-01 | ZIPs montados no teste e binário do próprio Cerberus | 4 | active |
| T-ZIP-02 | N2 | ZIP quebrado, cifrado, ZIP64, com método não suportado ou registro central ilegível gera status de leitura e lacuna. | SEC-01, DET-01 | ZIPs montados e corrompidos no teste | 7 | active |
| T-ZIP-03 | N2 | Aninhamento, expansão e número de entradas respeitam orçamento; pai agrega lacunas dos filhos. | AR-02, DET-01 | ZIPs aninhados e bomba de zeros montados no teste | 5 | active |
| T-WRK-01 | N4 | Worker respeita prazo, limite de memória e processo único (sem filhos), registra pico de memória e o núcleo não trava. | SEC-01, AR-02 | gatilhos de falha só em build de desenvolvimento; texto inerte | 4 | active |
| T-WRK-02 | N4 | Falha, resposta inválida ou forjada do worker fica restrita ao item; hash do topo vem do núcleo e os itens seguintes continuam. | SEC-01, AR-01 | gatilhos de falha só em build de desenvolvimento; texto e ZIP vazio | 5 | active |
| T-WRK-03 | N4 | Worker no AppContainer não lê o arquivo pelo caminho, não escreve na pasta do usuário e não conecta à rede local. | SEC-01 | gatilhos de falha só em build de desenvolvimento; porta local aberta pelo teste | 3 | active |
| T-EVAL-01 | N5 | Comparação entre rodadas aponta exatamente os casos que mudaram, com regressão, melhoria, adicionados e removidos, sem confundir ruído de memória e latência com mudança. | PERF-01 | corpus sintético em pasta temporária | 8 | active |
| T-FUZ-01 | N2 | Parser mantém invariantes de árvore, lacuna, hash e orçamento sob mutação determinística de PE e ZIP. | SEC-01, DET-01 | PE e ZIPs montados no teste, 9.200 mutações | 5 | active |
| T-FUZ-02 | N2 | Validação da resposta do worker recusa adulterações dirigidas e só aceita árvore do pedido sob mutação do JSON. | SEC-01, AR-01 | resposta legítima montada no teste, 3.000 mutações | 7 | active |
