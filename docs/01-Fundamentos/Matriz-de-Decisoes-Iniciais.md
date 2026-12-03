---
id: MATRIZ
title: Matriz de decisões iniciais
status: vigente
owner: arquitetura
updated: 2026-11-17
---

# Matriz de decisões iniciais

[Portal](../00-Inicio/Home.md) · [Fontes](Analise-das-Fontes.md) · [ADRs](../08-ADRs/Registro.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

`I` = Integrado, Volume I. `A` = Adendo. Custos incluem integração e sustentação. Os pareceres orientam o roadmap. A decisão normativa requer ADR aprovado. As fontes documentam capacidades e propostas. A validação local de produto está pendente.

| ID | Origem e proposta | Problema e benefício | Alternativa, risco e custo | Parecer e critério para manter |
| --- | --- | --- | --- | --- |
| D-01 | I pp. 3–7, 22. Núcleo local modular Rust. | CLI e futura GUI compartilham comportamento. | Binário com módulos e worker separado. Muitos crates antecipam contratos. Custo médio. | APROVAR COM RESTRIÇÕES. Criar fronteiras com chamadas concretas em `EXP-01`. |
| D-02 | I pp. 4, 6. Kafka, broker, gateway e Kubernetes como alternativas. | Orquestrar trabalho concorrente. | Fila local limitada. Infra distribuída tem custo alto. | REJEITAR para o produto local. Reavaliar com requisito novo de distribuição. |
| D-03 | I pp. 6–7, 16, 19, A pp. 8, 15. Workers e filas. | Limitar impacto e recursos. | Concorrência 1 como controle. Medir IPC, ACL e perda. Custo médio. | APROVAR COM RESTRIÇÕES em experimento. `AR-02` e `SEC-01`. |
| D-04 | I pp. 13–16, A pp. 5–7. goblin, LIEF, ZIP, hash e YARA-X. | Reconhecer estruturas e gerar sinais reproduzíveis. | Header mínimo como controle, goblin candidato, LIEF quando ampliar cobertura útil. Custo médio. | EXPERIMENTAR. Matriz de formatos, falsos positivos e ganho antes de duplicar dependências. |
| D-05 | A pp. 7–8, 17. 7z, RAR, ISO, MSI, PAK/IoStore, Unity e assets. | Localizar objetos internos relevantes. | PE/ZIP primeiro. FFI, criptografia e licenças aumentam custo alto. | ADIAR extensão. Priorizar por prevalência, cobertura e uso medidos. |
| D-06 | I pp. 13–15, A pp. 6–7. ClamAV, capa, FLOSS, DiE, Ghidra e similaridade. | Ampliar contexto. | Worker opcional ou laboratório. Custo médio/alto, sinais podem se duplicar. | EXPERIMENTAR após baseline, ablação e licenças. |
| D-07 | I pp. 8–10, 16, A pp. 9–12. Proveniência e abstenção. | Explicar achados e falhas de leitura. | Score único perde contexto. Custo médio para manter contratos. | APROVAR COM RESTRIÇÕES. `DET-01` e `DET-02`. |
| D-08 | I pp. 9–10, 24, A p. 15. Grafo em tempo real. | Ligar objetos e achados. | JSON com pais e evidências primeiro. Custo médio/alto de fan-out e projeção. | APROVAR COM RESTRIÇÕES. `AR-04` e utilidade antes de UI. |
| D-09 | I pp. 6, 10, 24, A pp. 12–16. SQLite, redb, Fjall, RocksDB. | Histórico e consulta local. | Relatório na primeira fatia. SQLite como baseline. KV exige índices, LSM exige avaliar compactação. Custo médio. | EXPERIMENTAR com `EXP-02`. Exigir ganho reproduzível e integridade equivalente. |
| D-10 | A pp. 13–14. DuckDB, Parquet/Arrow, LadybugDB, USearch. | Consulta analítica e relações complexas. | Exportação versionada e OLAP fora do runtime. Custo médio/alto de empacotamento. | ADIAR engines extras até haver consulta ou dataset que as justifiquem. |
| D-11 | I pp. 16–17, A pp. 9–11. ML tabular, bytes e GNN. | Ampliar detecção com ganho medido. | Baseline sem ML e linear. Viés, mudanças de distribuição e rótulos elevam custo. | ADIAR produção. `ML-01` a `ML-03`. Encerrar hipótese sem ganho no mesmo FPR. |
| D-12 | A pp. 11–14. Feedback e aprendizado local. | Revisão de alertas. | Contestação, adjudicação e release assinada. Treino por cliques expõe rótulos a poisoning. Custo alto. | REJEITAR treino automático. EXPERIMENTAR exportação revisada se necessária. |
| D-13 | I pp. 14–15, 17–19. ETW, Event Log, Sysmon, AMSI, Sigma, osquery, Health. | Correlacionar contexto e diagnosticar Windows. | Health de leitura sob demanda; medir lacunas dos sensores. Wazuh, Velociraptor e Suricata como referência. Custo alto. | ADIAR para fase própria. `WIN-01` e Defender ativo. |
| D-14 | I pp. 19–20, A p. 15. Speakeasy, sandbox e VM. | Investigar comportamento fora do escopo estático. | Contenção de parser, emulação e virtualização com objetivos distintos. Custo alto. | REJEITAR execução no host e sandbox própria para detonação. ADIAR pesquisa isolada com fixtures benignas. |
| D-15 | I pp. 20–21, A pp. 11–12. Quarentena e recuperação. | Resposta reversível a pedido do usuário. | Relatar na fatia inicial. Custo alto e falhas entre arquivo e banco. | ADIAR. Exigir ADR, autorização, identidade e recuperação. REJEITAR exclusão por score. |
| D-16 | I pp. 21, 27. TUF, Cosign e assinatura Windows. | Verificar origem e aceitar versões seguras. | Fixture com manifesto no protótipo, política real de chaves antes da distribuição. Custo médio/alto. | APROVAR COM RESTRIÇÕES. `SEC-03` antes de atualizar em campo. |
| D-17 | I pp. 3, 5, 9–10, 27, A pp. 15, 17. Tauri e visualização. | Entender achados e progresso. | CLI/JSON primeiro. Acessibilidade e IPC elevam custo. | ADIAR escolha de framework até contrato e valor de UX. |
| D-18 | Solicitação explícita. Nenhuma regra de negócio no banco. | Semântica portátil e auditável. | Domínio Rust, transação e versionamento técnico. Custo médio de concorrência e migração. | APROVAR. ADR-001 e `DB-01` bloqueante. |

[Pesquisa técnica](../02-Pesquisa/Tecnologias.md) · [Primeira fatia](../09-Experimentos/Primeira-Fatia.md).
