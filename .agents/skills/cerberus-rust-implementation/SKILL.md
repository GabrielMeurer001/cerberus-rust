---
name: cerberus-rust-implementation
description: Implementa uma fatia planejada do Cerberus em Rust, com workspace, testes, fixtures sintéticas, limites de parser e o mesmo gate do CI.
---

# cerberus-rust-implementation

Parta de um plano aprovado ou de uma correção local com objetivo, risco e verificação. Consulte [ADR-002](../../../docs/08-ADRs/ADR-002-Nucleo-e-fronteiras.md), [contratos](../../../docs/03-Arquitetura/Contratos.md), [EXP-01](../../../docs/09-Experimentos/Primeira-Fatia.md) e a [política de PR](../../../docs/governance/PR_REVIEW_POLICY.md).

1. Classifique o risco R0–R4 antes de editar. R3 (parser, entrada não confiável) e R4 (núcleo, IPC, permissões, isolamento) exigem também a [revisão de segurança](../cerberus-security-review/SKILL.md). Persistência exige [ADR-001](../../../docs/08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md) e `DB-01`.
2. Mantenha a estrutura mínima do ADR-002 (poucos módulos; extração de crate só com contrato e testes independentes), separando `src/` por camadas com dependências acíclicas: `domain/` (contratos, orçamentos e política puros, sem I/O nem parsers), `parsers/` (leitores estáticos de bytes inertes, sem `std::fs` nem retorno ao orquestrador), `scan.rs` (orquestração e leitura controlada em disco) e `main.rs` (CLI fina). Só crie novas pastas quando houver código real da responsabilidade, e extraia helpers/tipos compartilhados em módulos neutros para reaproveitamento em vez de duplicar lógica entre adaptadores. Commite `Cargo.lock`. Toda dependência nova traz justificativa, licença e alternativa na biblioteca padrão.
3. Escreva primeiro o teste que demonstra o comportamento do contrato, nomeado e ordenado pela skill [test-design](../cerberus-test-design/SKILL.md). Gere fixtures benignas ou sintéticas no próprio teste ou em `tests/fixtures` com manifesto de origem, formato esperado e SHA-256. Nunca adicione amostra maliciosa real nem execute a entrada.
4. Em código que lê bytes: valide tamanho, offset e expansão antes de alocar ou indexar; use aritmética checada; retorne `read_status` e lacuna em vez de `panic`. Código `unsafe` exige justificativa registrada e revisão de segurança. Política e classificação ficam em Rust, nunca no adaptador de persistência.
5. Rode o gate do [Rust CI](../../../.github/workflows/rust-ci.yml): `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` e `cargo test --workspace --locked`. Desabilitar teste ou lint para obter verde bloqueia a entrega.
6. Sincronize contratos e notas com a [documentação](../cerberus-documentation/SKILL.md). Entregue o diff com comandos e saídas reais para o [gate de aceite](../cerberus-acceptance-gate/SKILL.md) e para o [modelo de PR](../../../.github/PULL_REQUEST_TEMPLATE.md).

Se um contrato, limite numérico ou mecanismo de isolamento estiver indefinido, implemente a parte independente atrás de uma interface explícita e registre o pré-requisito. Não declare execução de testes que não ocorreu.
