---
name: cerberus-test-design
description: Define, nomeia e ordena testes do Cerberus pelo catálogo T-ÁREA-NN, preferindo adicionar caso a um teste existente em vez de criar teste novo.
---

# cerberus-test-design

Use antes de escrever ou alterar qualquer teste Rust ou caso de corpus. O [catálogo de testes](../../../docs/06-Qualidade/Catalogo-de-Testes.md) é a fonte de verdade. Critérios em [aceite](../../../docs/06-Qualidade/Criterios-de-Aceite.md).

1. **Procure primeiro.** Leia o catálogo e encontre um teste cujo propósito cubra o comportamento. Se existir, **adicione um caso** à tabela dele. Crie um ID novo só quando o propósito for diferente de todos os existentes.
2. **Nomeie.** ID `T-<ÁREA>-<NN>`, com áreas `CTR` contrato, `PE`, `ZIP`, `BUD` orçamento, `POL` política, `CLI`, `WRK` worker, `EVAL` ledger, `HASH` motor de lista de hashes, `YARA` motor de regras, `HIST` histórico de análises, `SIG` assinatura de executáveis, `SZ` contêiner 7z, `RAR` contêiner RAR, `GUI` shell desktop, `FUZ` mutação determinística e invariantes. Arquivo de teste = área (`tests/zip.rs`). Função = `t_<área>_<nn>_<propósito_curto>` em minúsculas. O ID nunca é reutilizado. Teste aposentado fica com status `retired` no catálogo.
3. **Um propósito, vários casos.** Escreva o teste como tabela de casos nomeados em kebab-case (`"nome-repetido"`). A mensagem de falha mostra `T-ZIP-03/nome-repetido`. Um caso novo cobre uma entrada nova, nunca o mesmo comportamento com outro valor sem motivo.
4. **Respeite a sequência por nível.** Uma área só ganha teste de nível maior quando o nível anterior passa: N0 contrato (serialização, round-trip, versões) → N1 formato válido → N2 entrada quebrada e limites → N3 CLI ponta a ponta → N4 worker e isolamento → N5 corpus no ledger. Testes `FUZ` cobrem N2 em massa e só entram depois dos testes N2 dirigidos da área; um defeito achado por fuzzing vira caso nomeado no teste dirigido da área.
5. **Fixtures.** Gere entradas sintéticas no próprio teste sempre que possível. Arquivo em `tests/fixtures/` exige entrada no manifesto com origem, formato esperado e SHA-256. Nunca use amostra maliciosa real nem execute a entrada.
6. **Corpus do ledger.** Casos de avaliação usam ID `C-<ÁREA>-<NN>` com o mesmo vocabulário de áreas (o corpus local gerado por `cerberus corpus init` usa `C-LOC-NNNN`), para que a comparação entre rodadas aponte qual caso melhorou ou piorou.
7. **Atualize o catálogo no mesmo diff:** ID, nível, propósito em uma frase, critério de aceite, fixtures, número de casos e status.

Entregue a linha do catálogo, o nome do teste e a saída real de `cargo test`. Teste desabilitado para obter verde bloqueia a entrega, conforme [rust-implementation](../cerberus-rust-implementation/SKILL.md).
