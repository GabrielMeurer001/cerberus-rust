---
id: ADR-001
title: Regras de negócio na aplicação
status: aprovado
owner: arquitetura
updated: 2026-11-17
---

# Regras de negócio na aplicação

[Registro de ADRs](Registro.md) · [Portal](../00-Inicio/Home.md) · [Controle DB-01](../06-Qualidade/Criterios-de-Aceite.md)

## Decisão obrigatória

**Nenhuma regra de negócio no banco de dados.** O domínio e os casos de uso em Rust são a autoridade para interpretar evidências, classificar, autorizar, alterar estado, aplicar retenção e decidir ações. A regra vale para todo armazenamento do Cerberus, inclusive SQLite, KV, cache, histórico, grafo, exportações analíticas, migrações, cargas e consultas embutidas em código. Trocar de engine preserva a regra.

A solicitação do mantenedor torna a decisão vigente em 17/11/2026. As propostas de engine nos PDFs continuam em avaliação. O proprietário conceitual é arquitetura, com revisão por quem mantém o domínio e a persistência.

## Fronteira de responsabilidade

| Permitido na persistência | Obrigatório na aplicação |
| --- | --- |
| Tipos e formato físico, nulidade estrutural, chaves primárias, FKs preventivas, unicidade de identidade, índices e limites estritamente representacionais. | Obrigatoriedade condicional, dependência entre atributos com significado de produto, invariantes de domínio e interpretação de erros de integridade. |
| CRUD parametrizado, paginação, ordenação, JOINs e agregações estruturais sobre fatos persistidos. | Calcular score, severidade, confiança, cobertura, classificação, recomendações ou relações que dependem de política. |
| Transações, isolamento, durabilidade, deduplicação por ID técnico e gravação condicional por versão esperada. | Validar transições, resolver concorrência conforme o domínio, definir a chave idempotente, decidir o que reprocessar ou publicar. |
| Receber resultado e proveniência, projetados no Rust, e persistir o lote. | Escolher o conteúdo e a versão do resultado. Autorização de leitura, exportação, quarentena, restauração e expurgo fica no caso de uso. |
| Copiar, renomear e converter representações de maneira determinística e sem mudança de significado. | Reclassificar dados, aplicar política nova, recalcular projeções semânticas ou expirar itens mediante rotina versionada em Rust. |

### Proibições operacionais

- Proibidos triggers, procedimentos armazenados, funções SQL/UDFs próprias, views ou colunas geradas que executem ou ocultem regras de negócio. Para o Cerberus, triggers, procedimentos armazenados e UDFs são vedados no schema e na configuração do aplicativo. Views e colunas geradas só podem representar dados estruturalmente, com finalidade e justificativa revisadas.
- Nenhum `CHECK`, `DEFAULT`, índice parcial, `CASE`, filtro, UPSERT, ação referencial, regra embutida em chave KV, consulta de grafo ou job do banco pode escolher uma decisão de produto, uma transição ou um efeito colateral. FKs usam rejeição de inconsistências. A aplicação enumera e executa exclusões e demais efeitos de domínio.
- Configuração de usuário, feedback e saídas versionadas podem ser dados persistidos. Artefatos de política executável, tabelas de decisão autoritativas, thresholds e scripts de regra são mantidos em código ou em artefatos externos versionados e verificados pelo aplicativo. O banco pode registrar versão, digest, origem e resultado. Conteúdo recuperado passa por validação e jamais autoriza uma ação por si só.
- SQL pode usar filtro por valor já persistido ou limite calculado pela aplicação. A interpretação pertence ao caso de uso. Exemplo permitido para leitura técnica é paginar achados por severidade já gravada. Para retenção, SQL pode localizar candidatos por data de corte fornecida. O Rust valida elegibilidade e proteções, decide os IDs e manda persistir o efeito atomicamente.

## Concorrência, migração e recuperação

A aplicação carrega a versão esperada, valida os dados e decide com uma política identificável. A porta de persistência grava o lote de estado e evidências no mesmo commit, condicionado à versão esperada. A condição compara IDs e versões técnicas. Diante de conflito, releia o estado e reavalie a decisão antes de repetir. Só publique eventos duráveis depois do commit. Registre resultados anteriores e sua política. Reclassificação produz nova revisão com proveniência e exige um caso de uso explícito.

Dados antigos são convertidos estruturalmente, mantendo significado e origem. Quando falta informação para uma avaliação atual, preserve o fato histórico e registre a limitação. Use migração versionada e teste leitura de versões anteriores, recuperação após falha e idempotência. Sistemas externos de arquivos não compartilham a transação do banco. Um eventual fluxo de quarentena requer intenções duráveis, verificação de identidade e reconciliação pelo aplicativo.

## Justificativa e verificação

Regras em SQL ou no banco facilitariam executar tudo em um ponto transacional, ao custo de espalhar decisões entre schema, engine e aplicação. Regras no Rust com portas de persistência permitem testes em memória, políticas versionadas e a mesma semântica ao trocar o adaptador. O custo é implementar explicitamente a concorrência otimista, recuperação e operações atômicas.

Qualquer mudança em migrations, SQL, filtros, stores KV, projeções ou relatórios com interpretação passa por revisão semântica e por teste de paridade entre memória e adaptador. Inspecione também os objetos efetivamente instalados pelo schema. Teste concorrência, rollback e replay quando aplicável. Um conflito com esta decisão é `FAIL` no `DB-01` e bloqueia a entrega. Qualquer proposta para mudar a regra exige autorização explícita do mantenedor e ADR sucessor. A seleção de banco é tratada pelo [benchmark de persistência](../09-Experimentos/Benchmark-de-Persistencia.md).
