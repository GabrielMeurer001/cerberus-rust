---
id: ADR-007
title: Acesso do Cerberus Knowledge a evidências
status: provisorio
owner: arquitetura
updated: 2026-11-17
---

# Acesso do Cerberus Knowledge a evidências

[Registro](Registro.md) · [Cerberus Knowledge](../11-Knowledge/Visao-e-Requisitos.md) · [Contratos do scanner](../03-Arquitetura/Contratos.md)

**Contexto.** Uma explicação útil pode combinar material teórico com resultado de uma análise. Copiar todo o histórico abre custo de sincronização, exposição de dados e dificuldade de revogação. O significado de um documento e o de uma observação têm origens distintas.

**Decisão provisória.** Separar o grafo de conhecimento, os índices de conteúdo e o grafo operacional de evidências. K6 usa porta Rust tipada de leitura, com sessão e sujeito autorizados no caso de uso. Obter os campos mínimos sob demanda, preservar cobertura e revalidar a autorização na apresentação. Passar observação, inferência e relação teórica como tipos separados. Uma referência pode unir IDs para navegação. O resultado retornado está sujeito ao contrato do scanner. O modelo recebe conteúdo selecionado, sem acesso ao store, ferramentas ou comandos de segurança.

**Alternativas e custos.** Uma importação integral simplificaria consultas livres, porém ampliaria vazamentos, cópias e inconsistências. Usar só a base curada é o padrão até existir motivo e autorização para incluir evidências. A porta de leitura torna escopo e revogação testáveis, com custo de contratos, compatibilidade e testes de concorrência.

**Fechamento.** Fechar o contrato quando F3 oferecer dados de operação versionados. A aceitação precisa provar acesso mínimo e revogação, distinção de fonte e semântica de cobertura preservada em `KN-AC02`, `KN-AC03`, `KN-AC06`, `KN-AC10` e `DB-01`. [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md) · [ADR-004](ADR-004-Evidencia-e-Cobertura.md).
