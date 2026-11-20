---
id: CTR
title: Contratos conceituais
status: provisorio
owner: arquitetura
updated: 2026-11-19
---

# Contratos conceituais

[Portal](../00-Inicio/Home.md) · [Arquitetura](Arquitetura-Inicial.md) · [Evidência e cobertura](../08-ADRs/ADR-004-Evidencia-e-Cobertura.md)

Contrato para a fatia inicial. Os nomes técnicos identificam campos candidatos. Fechar serialização e limites numéricos no experimento.

| Contrato | Campos e invariantes |
| --- | --- |
| ScanRequest | schema_version, scan_id, seleção, perfil, budgets, versões esperadas. IDs estáveis para repetição intencional e escopo explícito. |
| ScanSession | scan_id, estado técnico, política efetiva, início/fim UTC, progresso monotônico, quantidades por resultado e razão, revisão esperada. O Rust controla transições. |
| Subject / VirtualObject | subject_id, parent_id, identidade observada, formato e versão de parser, localizador interno, faixa/offset validado e espaço de referência, tamanhos, read_status. Entradas repetidas em um ZIP mantêm IDs distintos via ordem/ID da entrada. Hash agrega conteúdo e não substitui identidade ou contexto. |
| EngineReport | engine_id/version, attempts, status, bytes lidos/expandidos, duração, material examinado, evidências e lacunas. Validar comprimentos, tipos e limites antes de usar. |
| Evidence | evidence_id, scan_id, subject_id, origem e versão, regra/modelo quando aplicável, horário, categoria observação/inferência, referência de bytes ou fonte e descrição segura. Uma inferência ML carrega score e versão de calibração se houver. |
| Finding | finding_id, revisão, versão da política, avaliação, qualidade, severidade, escopo coberto e lacunas, referências de evidências, corroboração, motivo e orientação. Revisar cria outro registro auditável. |
| Event / GraphDelta | schema_version, scan_id, idempotency_key, seq técnica, timestamp, atos/arestas e evidências de suporte. Snapshot fechado em watermark. Retomada desde último seq conhecido dentro da janela de replay. |

## Serialização da F1

O relatório da CLI está fechado no esquema **0.12.0** (`src/domain/contract.rs`). `ScanReport` traz `schema_version`, `profile` (opcional desde 0.11.0: `rapido`, `inteligente`, `completo` ou `personalizado`, [ADR-018](../08-ADRs/ADR-018-Roteamento-e-Fusao.md)), `scan_id`, `tool_version`, `policy_version`, horário, duração, `subjects`, `evidence` e `findings`. Cada `Subject` traz identidade (`subject_id`, `parent_id`, `locator`), `size`, `sha256`, `format`, `read_status`, `bytes_read` e `gaps`; `format` aceita `seven_zip` e `rar` desde 0.7.0 ([ADR-013](../08-ADRs/ADR-013-Leitura-de-7z-e-RAR.md)) e `data` desde 0.12.0, para dado sem código reconhecido pelo conteúdo ([ADR-023](../08-ADRs/ADR-023-Dados-sem-Codigo.md)); `pe` (desde 0.2.0) e `worker` (desde 0.3.0) são opcionais e aparecem só quando existem. Filhos de contêiner usam `subject_id` do pai seguido de `/` e da ordem no diretório central, então nomes repetidos mantêm IDs distintos. Leitura de relatório com major diferente é recusada com erro explícito; minor anterior continua legível. `Subject` ganhou `scanned_by` (motores que examinaram o conteúdo no worker, desde 0.5.0). `Evidence` ganhou `indicator` opcional (desde 0.4.0; padrões de regra desde 0.5.0; `packing_pattern` e `valid_signature` desde 0.6.0, [ADR-012](../08-ADRs/ADR-012-Assinatura-Authenticode.md); `ml_score` desde 0.8.0, registrado em shadow e ignorado pela política 0.5.0, [ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md); desde 0.10.0, `ml_score` marca score abaixo do limiar e `ml_above_threshold` score no limiar ou acima, que a política 0.7.0 usa para levar a suspeito só DLL .NET pontuada pelo booster validado no `GAME-01`), lido pela política ([ADR-004](../08-ADRs/ADR-004-Evidencia-e-Cobertura.md)). Desde 0.9.0 ([ADR-017](../08-ADRs/ADR-017-Risco-Confianca-Cobertura.md)), todos opcionais: `PeInfo` traz `exports` (até o orçamento de imports) e `exports_total`, `overlay` (`offset`, `size`, `only_certificate`), `is_dotnet`, `has_rich_header`, `resource_types` e `anomalies` (`section_beyond_eof`, `entry_outside_sections`, `writable_executable_section`, `high_entropy_section`, `overlay_present`), que são contexto e não entram na política; cada seção traz `entropy_milli` (entropia de Shannon em milésimos de bit por byte). `Subject.stages` lista etapas opcionais registradas só pelo núcleo, com `stage`, `status` (`completed`, `not_applicable`, `disabled`, `unavailable`, `budget_exceeded`, `failed`), `detail` e, desde 0.11.0, `tool_version` e `duration_ms` nas etapas de ferramenta externa; hoje `ml` em cada PE, `signature` no PE selecionado e, nos perfis `inteligente`, `completo` e `personalizado` (`scan --profile`, [ADR-018](../08-ADRs/ADR-018-Roteamento-e-Fusao.md)), uma etapa por ferramenta externa (`die`); no inteligente, o `detail` começa por `acionada por <gatilho>` ou diz que nenhum gatilho disparou, que fica `not_applicable` em objeto fora do formato e em PE dentro de contêiner ([ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md)). Evidências do DiE têm `origin` `die`, sem indicador. O worker que devolver estágio é recusado. `ScanRequest`, `ScanSession`, `EngineReport` e `Event / GraphDelta` continuam conceituais até haver consumidor.

## Sessão, leitura e classificação

Estado da sessão representa execução. Use `created`, `running`, `completed`, `completed_with_errors`, `cancelled` e `failed`. Reinício marca execução interrompida e retoma de checkpoint explícito quando disponível, preservando o estado anterior. Só aceitar pausa após haver teste de retomada. Estados finais são imutáveis nessa revisão.

Leitura informa `complete`, `partial`, `encrypted`, `unsupported`, `budget_exceeded`, `parser_error`, `io_error` ou `cancelled`. Informe o que foi examinado e o denominador conhecido. Se o índice sequer foi lido, total de filhos fica desconhecido. Sem confundir enumeração, bytes examinados, formatos elegíveis e objetos analisados. Cada pai mostra lacunas relevantes oriundas dos filhos.

| Avaliação | Quando comunicar |
| --- | --- |
| Ameaça identificada | Evidência forte e específica sob a política revisada. Apresente a origem, a corroboração disponível e as lacunas restantes. |
| Suspeito | Sinais relevantes ou conflitantes que justificam investigação, sem base suficiente para afirmação forte. |
| Ausência de evidências detectadas | Plano mínimo de análise do objeto foi satisfeito. Descreva escopo e motores aplicados. |
| Inconclusiva | Evidência insuficiente e cobertura insuficiente. Informe o motivo e preserve observações prévias. |

## Compatibilidade e armazenamento

Eventos distinguem UTC de duração monotônica. Nos sensores futuros, use identificador do provider ou PID acompanhado do início e contexto do host. Relações `contains`, `matched_rule` e `supports` carregam origem. `executed_as` exige observação correspondente. Um salto de versão major exige suporte explícito ou erro recuperável. Campos novos opcionais precisam de fixtures de versões anterior e atual. Caminhos de usuário e conteúdo sensível são localizados na apresentação ou protegidos por minimização.

Em caso de dois escritores lógicos, a aplicação valida transição, tenta commit por revisão esperada e reavalia em caso de conflito. Identidades e proveniência são preservadas no replay. A implementação do contrato é sujeita a [DB-01 e AR-01](../06-Qualidade/Criterios-de-Aceite.md).
