---
id: OSS-01
title: Pesquisa comparativa de projetos open-source
status: provisorio
owner: pesquisa
updated: 2026-11-20
---

# OSS-01 · Pesquisa comparativa de projetos open-source

[Portal](../00-Inicio/Home.md) · [Mapa](../00-Inicio/Mapa-do-Conhecimento.md) · [Tecnologias](Tecnologias.md) · [Acompanhamento](../10-Acompanhamento/README.md) · [Registro de ADRs](../08-ADRs/Registro.md)

Pesquisa somente leitura feita em 20/11/2026 a partir do briefing `PESQUISA-OSS-01` do mantenedor. Nada foi clonado, instalado, executado ou treinado. O código externo foi lido arquivo a arquivo pela API do GitHub (menos de 2 MB no total) e todas as referências estão fixadas por commit. Nenhum teste externo foi executado: todos ficam `NOT RUN`. Nada aqui altera código, contrato, política ou dependência do Cerberus. Recomendações são **PROPOSTA** e aguardam aprovação.

Classes de evidência: **A** código e testes lidos; **B** código lido, sem teste relevante localizado; **C** documentação ou anúncio, não conferido no código; **D** inferência ou lacuna.

O briefing sugeria nove arquivos em `docs/10-Pesquisas/OSS-01/`. O prefixo `10-` já pertence ao [Acompanhamento](../10-Acompanhamento/README.md), e o volume cabe num documento, por isso a pesquisa fica consolidada aqui, nas nove seções pedidas.

## 1. Resumo executivo

**Decisão proposta.** Nenhum dos projetos estudados substitui o núcleo do Cerberus nem justifica incorporar código agora. Os dois motores Rust mais próximos (PRX-SD e AetherAV) são antivírus residentes, sem modelo de cobertura, e o caminho de isolamento no Windows do PRX-SD é um stub. O ganho está em **padrões**: identidade de resultado e cache (Assemblyline), execução por estágios em vez de DAG genérico (Assemblyline/Karton), feed de mudanças por pasta (HORUS), avaliação por fornecedor ausente e teste pareado (AntiVirusAI), e testes de regressão contra os antipadrões de cobertura que os concorrentes têm.

**O que o Cerberus já faz melhor que os concorrentes lidos** (manter):

- Limite estourado e erro de motor não viram "limpo". O PRX-SD devolve `Clean` para arquivo acima do limite e tem teste afirmando isso; o MalChela trata diretório de regras ausente como "sem erro". No Cerberus, falha do YARA-X tira `scanned_by` e deixa o plano mínimo incompleto (`src/engines/yara.rs:96-102`), e estágios opcionais têm estado tipado ([ADR-017](../08-ADRs/ADR-017-Risco-Confianca-Cobertura.md)).
- Sem rede no caminho de análise. MalChela, Malhaus e PRX-SD consultam serviços externos (VirusTotal e outros) por padrão ou com um flag; o HORUS só com `--enrich`.
- Ferramenta externa em processo próprio, AppContainer e Job Object ([ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md)). Nenhum concorrente Windows lido contém seus parsers: HORUS roda em processo, MalChela chama UPX e 7-Zip sem sandbox, PRX-SD não implementou o sandbox Windows.
- Assinatura válida não rebaixa padrão malicioso (`src/domain/policy.rs:126-140`) e filho sinalizado sobe ao pai (`src/domain/policy.rs:214-235`). O AntiVirusAI mostra arquivo assinado como verde e o pula na quarentena.
- Protocolo de ML com split temporal, teste selado e bootstrap por semana ([EXP-13](../09-Experimentos/Protocolo-ML-02.md)). O AntiVirusAI usa split aleatório estratificado e escolhe o limiar no próprio teste.

**Melhores oportunidades, em ordem** (detalhe na seção 5):

| # | Oportunidade | Pendência | Nota | Categoria |
| --- | --- | --- | ---: | --- |
| OP-011 | Sensibilidade por autor, fornecedor ausente e teste pareado de McNemar nas avaliações já feitas | `GAME-01`, `ML-02`, H4 | 89 | INSPIRAR |
| OP-003 | Executor do Studio por estágios ordenados com aceitação por tipo antes do DAG | ADR-019, Studio | 88 | INSPIRAR |
| OP-001 | Auditar e completar regressões "limite, erro e ausência nunca viram sem evidência" | `COV-01`, `DET-01` | 86 | INSPIRAR |
| OP-002 | Chave de identidade de resultado e cache (hash + motor + versões + configuração + parcial) | ADR-019, snapshots | 83 | INSPIRAR |
| OP-005 | Feed de mudanças por pasta ou projeto (adicionado, alterado, restaurado, ausente, avaliação mudou) | F4 Projetos, F3 | 83 | INSPIRAR |

**Riscos e lacunas principais.** (1) No congelamento, parte do que o painel dava como entregue não estava no Git (`src/domain/graph.rs` e as regras .NET); os commits `ca15736` e `e4a2aa9` resolveram isso no mesmo dia (seção 2). (2) O repositório declara `MIT OR Apache-2.0` sem arquivo `LICENSE` na raiz. (3) Adotar capa e FLOSS exige baixar cerca de 69 MB de pacotes oficiais, acima do orçamento desta rodada. (4) Licenças copyleft (GPL/AGPL) em Manalyze, ClamAV, Velociraptor, MWDB, CAPE e no Unicorn usado pelo AetherAV limitam o reúso a conceitos.

**Primeira release.** Não depende de nenhuma oportunidade daqui. O que a bloqueia é interno: commitar o trabalho em andamento, `LICENSE`, teste do pacote em Windows limpo, `REL-01`, `SEC-02` e decidir o que fazer com as telas simuladas (seção 6, aba F).

## 2. Inventário do Cerberus (estado local comprovado)

**Congelamento lógico.** `main` em `0f98297` (20/11/2026 01:27 -03:00), 55 arquivos modificados e 5 caminhos não rastreados, lidos sem alteração. Fontes: [Acompanhamento](../10-Acompanhamento/README.md), [Roadmap](../07-Planejamento/Roadmap.md), [Registro de ADRs](../08-ADRs/Registro.md), [Contratos](../03-Arquitetura/Contratos.md), [Plano híbrido](../07-Planejamento/Plano-Arquitetura-Hibrida.md), `Cargo.toml`, `src/`, `frontend/src/app/App.tsx` e `frontend/src-tauri/src/main.rs`.

| Área | Estado confirmado no código | Divergência ou observação |
| --- | --- | --- |
| Contrato e política | `SCHEMA_VERSION` 0.10.0 (`src/domain/contract.rs:6`), `POLICY_VERSION` 0.7.0 (`src/domain/policy.rs:13`); `ReadStatus`, `Assessment`, `EvidenceCategory` e `StageStatus` tipados | A nota do painel diz que a promoção do .NET está "não commitada"; ela está no commit `0f98297` (10 arquivos, incluindo `policy.rs` e `tests/pol.rs`). |
| Scanner F1–F2 | PE, ZIP, 7z e RAR no worker; hash, YARA-X 1.23 com `dotnet-module`, Authenticode | `yara-x` 1.23 é a última release (v1.23.0, 05/11/2026). |
| H5 YARA .NET | Em andamento no momento da leitura; commitado depois em `ca15736` (`rules/cerberus-base.yar`, `import "dotnet"`, regras `CRB_0010…` para mods BepInEx/MelonLoader/Harmony, fixtures em `tests/fixtures/dotnet/`, `T-YARA-04`) | Não duplicar. |
| F3 histórico e grafo | `historico.sqlite` v2, CLI `history`, projeção de grafo | `src/domain/graph.rs` não era rastreado no congelamento; entrou em `ca15736`. |
| F4 desktop | 13 comandos Tauri (scan, histórico, grafo e 9 do Sentinel) | Busca por hash, limpar histórico e perfis/modelos no desktop continuam pendentes, como no painel. |
| Sentinel S0–S4 | No desktop usa `TauriSentinelPort`; no navegador, `SentinelSimulator` (`App.tsx:41`) | O briefing diz que "parte da UI usa simulação". Isso vale só para o protótipo no navegador. `ProcessKey` = `host_id`, `boot_id`, `pid`, `created_at_unix_ms` e `process_guid` opcional (`src/domain/sentinel.rs:19-27`). |
| Studio | Protótipo de UI com dados locais; ADR-019 em proposta | Sem catálogo, snapshot ou executor em Rust. |
| Knowledge | K0 documental e protótipo simulado | Congelado, como no painel. |
| ML H4 | Três boosters; .NET decide até `Suspicious` só em DLL .NET; demais em shadow | O desafio EMBER2024 já foi usado em [Modelos externos](../09-Experimentos/Modelos-Externos.md); não repetir. |
| Licença do repositório | `Cargo.toml` declara `MIT OR Apache-2.0` | **Não há `LICENSE`, `LICENSE-MIT` nem `LICENSE-APACHE` na raiz.** Titular a confirmar pelo mantenedor. |
| `AR-04` | PASS na F3 por projeção, sem grafo materializado | O briefing pede "não materializar grafo antes de AR-04 demonstrar necessidade". A projeção já passou; continua sem motivo para materializar. |

**Métrica do GAME-01, conferida no relatório.** "Mods .NET" tem 3.175 grupos (produto e versão, conforme o critério) de 2.409 autores, 0 FP. Limite unilateral de 95%: `1 − 0,05^(1/3.175)` = 0,094% por grupo. Por autor, `1 − 0,05^(1/2.409)` = **0,124%**. O critério `GAME-01` pede grupos de produto e versão, então o PASS vale. Pacotes de um mesmo autor tendem a compartilhar toolchain e código, e a sensibilidade por autor fica acima de 0,1%. Proposta OP-011: reportar os dois números.

## 3. Projetos e evidências

Todas as fichas: `data_consulta: 2026-11-20`, `testes_executados: NOT RUN`. Links fixados no commit indicado.

### P0.1 · MalChela

```yaml
projeto: MalChela
url: https://github.com/dwmetz/MalChela
revisao_ou_tag: 08265255f698669b506830b6e55390ecbb775bcc (release v4.5.0, 02/11/2026)
licenca_codigo: MIT (LICENSE, Doug Metz, 2025)
licencas_dados_regras_modelos: regras YARA em yara_rules/, detections.yaml, dados MITRE, NSRL; licença individual não conferida (desconhecido)
plataformas_confirmadas: crates Rust multiplataforma; servidor PWA em Python; Windows exige build tools e Python (C)
capacidades_confirmadas_no_codigo: yara-backend sobre YARA-X com erros tipados e timeout (A); Unpack estático com profundidade, dedup por SHA-256 e orçamento de saída (A); FileAnalyzer consulta VirusTotal (B)
testes_localizados: yara-backend/tests (chaos, concurrency, determinism, audit_evasion), unpack/tests/engine.rs
limitacoes: Analyze é um fluxo do servidor Python/MCP, não binário Rust; tiquery e VirusTotal disparam por padrão salvo Offline Mode; ferramentas externas sem sandbox
frentes_cerberus: Scanner (H5), Studio (composição), Knowledge (relatório)
recomendacao: INSPIRAR (erros tipados, rollup com "não executado"); EXPERIMENTAR DEPOIS (Unpack)
```

- **Composição.** Cada ferramenta é um crate binário independente no workspace ([Cargo.toml](https://github.com/dwmetz/MalChela/blob/08265255f698669b506830b6e55390ecbb775bcc/Cargo.toml)). O Analyze é documentado como fluxo do PWA/MCP: File Miner classifica, o fluxo despacha as ferramentas sugeridas e junta um relatório no formato de Zeltser, com teto de 25 arquivos e 5 extrações aninhadas ([analyze.md](https://github.com/dwmetz/MalChela/blob/08265255f698669b506830b6e55390ecbb775bcc/docs/coretools/analyze.md)) — **C**. A proveniência é preservada porque o rollup embute o relatório de cada ferramenta e deixa em branco as seções que exigem julgamento (sumário executivo, confiança de família). Isso converge com a "explicação sem veredito" do Cerberus.
- **Erros do YARA.** `yara-backend/src/error.rs` distingue `CompileFailed`, `UnsupportedModule`, `SourceTooLarge`, `ScanInputTooLarge`, `ScanFailed`, `Timeout` e `RulesDirGone` ([L12-L45](https://github.com/dwmetz/MalChela/blob/08265255f698669b506830b6e55390ecbb775bcc/yara-backend/src/error.rs#L12-L45)) — **A**. Na camada da ferramenta, porém, diretório de regras ausente é afirmado como "não é erro" ([yara_scan.rs L185](https://github.com/dwmetz/MalChela/blob/08265255f698669b506830b6e55390ecbb775bcc/fileanalyzer/src/yara_scan.rs#L185)), o que produz lista vazia indistinguível de "sem match".
- **Unpack.** Limites `MAX_NODES = 200` e timeout externo de 180 s ([engine.rs L67-L68](https://github.com/dwmetz/MalChela/blob/08265255f698669b506830b6e55390ecbb775bcc/unpack/src/engine.rs#L67-L68)), orçamento de saída, profundidade e dedup por SHA-256 registrados como nota no nó ([L175-L204](https://github.com/dwmetz/MalChela/blob/08265255f698669b506830b6e55390ecbb775bcc/unpack/src/engine.rs#L175-L204)). Chama UPX e 7-Zip sem shell e com timeout, mas sem contenção ([external.rs](https://github.com/dwmetz/MalChela/blob/08265255f698669b506830b6e55390ecbb775bcc/unpack/src/external.rs)), e grava payloads em disco.
- **Rede.** O FileAnalyzer chama `check_virustotal` no fluxo principal ([main.rs L134](https://github.com/dwmetz/MalChela/blob/08265255f698669b506830b6e55390ecbb775bcc/fileanalyzer/src/main.rs#L134)). A [política de privacidade](https://github.com/dwmetz/MalChela/blob/08265255f698669b506830b6e55390ecbb775bcc/privacy.md) admite envio de hash e, em alguns casos, de conteúdo. Incompatível com o Cerberus por padrão.
- **MCP.** O repositório traz um plugin `.claude-plugin/` com `AGENTS.md` próprio. Foi tratado como dado e não ativado. Não adotar.

### P0.2 · PRX-SD

```yaml
projeto: PRX-SD
url: https://github.com/openprx/prx-sd
revisao_ou_tag: df613b75e8460831708c54475a9e93bf618a7400 (release v0.2.3, 23/03/2026; último push 24/05/2026)
licenca_codigo: MIT OR Apache-2.0 (Cargo.toml; LICENSE-MIT e LICENSE-APACHE)
licencas_dados_regras_modelos: signatures-db/ e importação ClamAV (CVD sob termos próprios da Cisco); desconhecido
plataformas_confirmadas: Linux para fanotify, memória, rootkit e eBPF (C); sandbox Windows não implementado (A)
capacidades_confirmadas_no_codigo: ScanResult com 3 níveis (B); pontuação heurística por pesos fixos (A); ML ONNX via tract atrás de feature (B); verificação Ed25519 de atualização (A)
testes_localizados: crates/core/tests/* (cross_false_positive, cross_pipeline, eicar…), testes unitários em scanner.rs, verify.rs, scoring.rs
limitacoes: sem estado de cobertura; arquivo grande vira Clean; driver minifilter Windows em C; residente
frentes_cerberus: Scanner, F5/SEC-03 (atualização)
recomendacao: REJEITAR como base; INSPIRAR para assinatura de atualização
```

- **Resultado.** `ThreatLevel` = `Clean`, `Suspicious`, `Malicious` e `ScanResult` sem campo de cobertura ou erro ([result.rs L6-L79](https://github.com/openprx/prx-sd/blob/df613b75e8460831708c54475a9e93bf618a7400/crates/core/src/result.rs#L6-L79)) — **B**.
- **Limite vira limpo.** O scanner pula arquivo acima de `max_file_size` ([scanner.rs L38-L43](https://github.com/openprx/prx-sd/blob/df613b75e8460831708c54475a9e93bf618a7400/crates/core/src/scanner.rs#L38-L43)), e o teste `scan_file_oversized_returns_clean` afirma `ThreatLevel::Clean` ([L458-L476](https://github.com/openprx/prx-sd/blob/df613b75e8460831708c54475a9e93bf618a7400/crates/core/src/scanner.rs#L458-L476)) — **A**. É o antipadrão que o [ADR-017](../08-ADRs/ADR-017-Risco-Confianca-Cobertura.md) proíbe.
- **Windows.** `WindowsSandbox::execute` retorna erro "not yet implemented" ([windows.rs L1-L41](https://github.com/openprx/prx-sd/blob/df613b75e8460831708c54475a9e93bf618a7400/crates/sandbox/src/windows.rs#L1-L41)) — **A**. O README anuncia sandboxing sem dizer que ele não existe no Windows.
- **Heurística.** Pesos fixos por achado e corte em 30 (suspeito) e 60 (malicioso) ([scoring.rs L183-L186](https://github.com/openprx/prx-sd/blob/df613b75e8460831708c54475a9e93bf618a7400/crates/heuristic/src/scoring.rs#L183-L186)), sem calibração.
- **Atualização.** Payload com assinatura Ed25519 destacada e testes de adulteração e chave errada ([verify.rs L7-L30](https://github.com/openprx/prx-sd/blob/df613b75e8460831708c54475a9e93bf618a7400/crates/updater/src/verify.rs#L7-L30)) — **A**. Não há versão nem expiração no trecho lido, ao contrário do TUF já citado em [Tecnologias](Tecnologias.md).
- **Eficácia.** Nenhuma métrica independente encontrada. "38K+ regras YARA" é volume, não evidência.

### P0.3 · HORUS

```yaml
projeto: HORUS
url: https://github.com/mobinert/HORUS
revisao_ou_tag: d4e580477aea7d97080d8fcdd74b45986219281d (release v4.1.0, 02/11/2026)
licenca_codigo: MIT
licencas_dados_regras_modelos: vocabulário de APIs e assinaturas embutido (signatures.hpp); sem dados externos
plataformas_confirmadas: Windows 10/11 x64, C++17, só APIs do sistema (BCrypt, WinHTTP, WinVerifyTrust) (C, coerente com o código)
capacidades_confirmadas_no_codigo: modo caso com estado, verificação por SHA-256 e feed de mudanças (A); clusters por TLSH, imphash, Rich e layout de seção (B)
testes_localizados: tests/test_case.cpp, test_diff.cpp, test_pe.cpp, test_score.cpp, release_checks.ps1
limitacoes: parser PE no mesmo processo; pontuação própria sem calibração; enriquecimento externo opcional
frentes_cerberus: F4 Projetos, F3 histórico, comparação entre rodadas
recomendacao: INSPIRAR
```

- **Caso persistente.** `Sample`, `DuplicateGroup`, `Cluster`, `IocRecord` (com `lookup_status = "not_requested"`) e `Change` (`kind`, `before_status`, `after_status`) ([case_types.hpp L10-L107](https://github.com/mobinert/HORUS/blob/d4e580477aea7d97080d8fcdd74b45986219281d/src/case_types.hpp#L10-L107)) — **A**. Teto de 5.000 arquivos ([case.hpp L86](https://github.com/mobinert/HORUS/blob/d4e580477aea7d97080d8fcdd74b45986219281d/src/case.hpp#L86)). A mudança é classificada por comparação com o estado anterior ([L340-L370](https://github.com/mobinert/HORUS/blob/d4e580477aea7d97080d8fcdd74b45986219281d/src/case.hpp#L340-L370)).
- **Semântica convergente.** A v4.0 passou a devolver `UNKNOWN` com pontuação nula para não PE e análise incompleta, "em vez de um falso CLEAN" (README) — **C**. É a mesma lição do [ADR-017](../08-ADRs/ADR-017-Risco-Confianca-Cobertura.md).
- **Release.** SHA-256 e atestação do GitHub nos artefatos; a nota de falso positivo lembra que atestação prova origem do build, não benignidade. Coerente com o plano de F5.

### P0.4 · Assemblyline 4

```yaml
projeto: Assemblyline 4
url: https://github.com/CybercentreCanada/assemblyline (meta-repo) + assemblyline-base, assemblyline-core
revisao_ou_tag: base 86859712893db0a0e7c3d5eab0b709a492a93c83; core 559822b70c40451c8c8faac779b96e2d1c8118cd
licenca_codigo: MIT (base, core e v4-service)
licencas_dados_regras_modelos: serviços comunitários com licenças próprias (não conferidas)
plataformas_confirmadas: Linux, contêineres, Elasticsearch e Redis (C)
capacidades_confirmadas_no_codigo: modelos de erro, tarefa, resultado e serviço (B); agendamento por estágios (B)
testes_localizados: não lidos nesta rodada
limitacoes: infraestrutura distribuída; não serve para desktop local
frentes_cerberus: Studio (executor, cache), ADR-019
recomendacao: INSPIRAR
```

- **Erros.** `FAIL_RECOVERABLE` ou `FAIL_NONRECOVERABLE` e tipos `MAX DEPTH REACHED`, `MAX FILES REACHED`, `MAX RETRY REACHED`, `SERVICE BUSY`, `SERVICE DOWN` e `TASK PRE-EMPTED` ([error.py L4-L15](https://github.com/CybercentreCanada/assemblyline-base/blob/86859712893db0a0e7c3d5eab0b709a492a93c83/assemblyline/odm/models/error.py#L4-L15)). Limite estrutural é erro tipado, não silêncio.
- **Identidade de resultado.** A chave de cache combina SHA-256, serviço, versão do serviço, versão da ferramenta, configuração da tarefa e o flag `partial`, que impede cache de resultado incompleto ([result.py L141-L162](https://github.com/CybercentreCanada/assemblyline-base/blob/86859712893db0a0e7c3d5eab0b709a492a93c83/assemblyline/odm/models/result.py#L141-L162)).
- **Serviço.** `stage`, `timeout` (60 s padrão), `is_external`, `uses_tags` e `enabled` declarados no manifesto ([service.py L149-L182](https://github.com/CybercentreCanada/assemblyline-base/blob/86859712893db0a0e7c3d5eab0b709a492a93c83/assemblyline/odm/models/service.py#L149-L182)). A tarefa carrega `depth`, `max_files`, `deep_scan`, `ignore_cache` e prioridade ([task.py L41-L67](https://github.com/CybercentreCanada/assemblyline-base/blob/86859712893db0a0e7c3d5eab0b709a492a93c83/assemblyline/odm/messages/task.py#L41-L67)).
- **Agendamento.** O plano é uma **lista de estágios ordenados**, e cada serviço entra no seu estágio se `accepts`/`rejects` casarem com o tipo do arquivo ([schedules.py L68-L84](https://github.com/CybercentreCanada/assemblyline-core/blob/559822b70c40451c8c8faac779b96e2d1c8118cd/assemblyline_core/dispatching/schedules.py#L68-L84)). Um sistema maduro, com centenas de serviços, não usa DAG arbitrário. Isso fundamenta OP-003.
- **Descartar.** Redis, Elasticsearch, Kubernetes, classificação de segurança e cotas de licença por serviço.

### P0.5 · AntiVirusAI

```yaml
projeto: AntiVirusAI
url: https://github.com/omritmanager/AntiVirusAI
revisao_ou_tag: bc2b86bd79886a62234ffbfaee26679ad719c9fe (sem release)
licenca_codigo: nenhuma declarada (sem LICENSE; API do GitHub: none) — reúso de código proibido
licencas_dados_regras_modelos: modelo em pickle (models/v7/lgbm_v7_correct.pkl); dados de MalwareBazaar e EMBER; desconhecido
plataformas_confirmadas: Windows, Python 3.11 (C)
capacidades_confirmadas_no_codigo: split aleatório estratificado (B); zerar features temporais (B); limiar escolhido no teste (B, thresholds.json)
testes_localizados: tests/avscan_tests/* (aplicação); etapas centrais do pipeline v7 são arquivos de 0 byte
limitacoes: sem licença; pickle exige execução de código para carregar; métricas não reproduzíveis
frentes_cerberus: metodologia de ML
recomendacao: INSPIRAR (metodologia); REJEITAR (código, modelo, limiares)
```

- **Split.** "All splits are stratified by label", semente 42, divisão 70/15/15 aleatória ([phase6_split_dataset.py](https://github.com/omritmanager/AntiVirusAI/blob/bc2b86bd79886a62234ffbfaee26679ad719c9fe/src/training/v7/phase6_split_dataset.py)) — **B**. Não há split temporal nem agrupamento por família ou produto. A "remoção temporal" zera as colunas de data mas mantém o split aleatório ([phase7_remove_temporal.py](https://github.com/omritmanager/AntiVirusAI/blob/bc2b86bd79886a62234ffbfaee26679ad719c9fe/src/training/v7/phase7_remove_temporal.py)).
- **Limiar no teste.** `best_f1` "maximiza F1 no test_balanced oficial", e o limiar de produção 0,225 é casado por recall com o modelo anterior ([thresholds.json](https://github.com/omritmanager/AntiVirusAI/blob/bc2b86bd79886a62234ffbfaee26679ad719c9fe/models/v7/thresholds.json)). O teste é balanceado, logo o FPR de 0,91% não reflete prevalência real.
- **Evidência mais útil.** O próprio autor relata FPR de 44,7% em instaladores de fornecedores fora do treino, depois 13,64% após retreino, e redução pareada com McNemar em 13.090 arquivos limpos (README e `thresholds.json`) — **C**. Para o Cerberus, o aprendizado é o protocolo de **fornecedor ausente** e o **teste pareado**, não o modelo.
- **Etapas vazias.** `05_train_v7.py`, `06_evaluate.py`, `07_calibrate_thresholds.py`, `04_remove_temporal.py`, `utils.py` e `config.yaml` têm 0 byte na árvore desta revisão. As conclusões não são reproduzíveis a partir do repositório.
- **Explicação.** Gemini opcional, alimentado "só com medições reais" (README) — **C**. Envia dados a serviço externo, contra o [LLM-01](../06-Qualidade/Criterios-de-Aceite.md).

### P0.6 · AetherAV

```yaml
projeto: AetherAV
url: https://github.com/MaliosDark/AetherAV
revisao_ou_tag: c3cc13f26aa5ed7bfad5951c99d2a07d39fcd12c (release v2026.2.0, 22/06/2026; sem push depois)
licenca_codigo: Apache-2.0 no Cargo.toml (L34); LICENSE com 8.473 bytes, menor que o texto padrão, e GitHub reporta NOASSERTION — conferir integridade do texto
licencas_dados_regras_modelos: assets/models, assets/rules; desconhecido. Backend de emulação usa unicorn-engine (licença a verificar; o Unicorn upstream é GPL-2.0, D)
plataformas_confirmadas: CLI, desktop Tauri e daemon anunciados (C)
capacidades_confirmadas_no_codigo: modelo de regressão logística em JSON com validação de dimensão (B); emulação Unicorn atrás de feature (B); alvos de fuzz em fuzz/fuzz_targets (B)
testes_localizados: testes unitários inline; 5 alvos de fuzz
limitacoes: README com "Honest status": em desenvolvimento, sem números de detecção publicados; residente (anti-ransomware, clipboard guard, firewall)
frentes_cerberus: Scanner (paridade CLI/desktop)
recomendacao: REJEITAR como base; INSPIRAR na honestidade de status
```

- **ML.** `LogisticModel` com `p = sigmoid(bias + Σ wᵢ·(xᵢ − meanᵢ)/scaleᵢ)` e `validate` que recusa vetores de tamanhos divergentes ([model.rs L6-L56](https://github.com/MaliosDark/AetherAV/blob/c3cc13f26aa5ed7bfad5951c99d2a07d39fcd12c/crates/aether-ml/src/model.rs#L6-L56)). Mais simples que o LightGBM do Cerberus e sem calibração.
- **Emulação.** Unicorn atrás da feature `unicorn` ([emulator.rs L1-L11](https://github.com/MaliosDark/AetherAV/blob/c3cc13f26aa5ed7bfad5951c99d2a07d39fcd12c/crates/aether-sandbox/src/emulator.rs#L1-L11)). Emulação de CPU dentro do processo do antivírus vai contra a fronteira do H7, que prevê ferramenta contida.
- **Comparação com PRX-SD.** Mesmo padrão: workspace Rust com crates por camada, Tauri no desktop, daemon residente, assinatura Ed25519 de atualização, ML opcional. Nenhum tem estado de cobertura por camada, e ambos priorizam proteção em tempo real, fora do escopo do Cerberus.

### Referências por subsistema

| Projeto · revisão | Licença | O que foi lido | Achado útil | Classe | Recomendação |
| --- | --- | --- | --- | --- | --- |
| [System Informer](https://github.com/winsiderss/systeminformer/blob/285199383da29d22a222cea0f488d5be203770f2/SystemInformer/include/procprv.h#L148-L326) · `2851993` | MIT | `PH_PROCESS_ITEM` em `procprv.h`, README, diretório `KSystemInformer/` | Identidade de processo com `ProcessId`, `CreateTime` (L160) e `ProcessSequenceNumber` (L311). O driver `KSystemInformer` existe à parte; o que exige driver não foi mapeado | B | INSPIRAR (OP-006) |
| [Velociraptor](https://github.com/Velocidex/velociraptor/blob/a3d60b422a389109ead41527dc9417c4895a9798/artifacts/definitions/Windows/System/Pslist.yaml#L1-L35) · `a3d60b4` | AGPL-3.0 | Artefato `Windows.System.Pslist` | Coletor declarativo com `parameters` tipados, `precondition` por SO e flag `DISABLE_DANGEROUS_API_CALLS` | B | INSPIRAR conceito (OP-013); código não |
| [Manalyze](https://github.com/JusticeRage/Manalyze/blob/8d7cbb5bc8c68103b429c6738b2f5cc5ce5e8a32/include/plugin_framework/threat_level.h#L22) · `8d7cbb5` | GPL-3.0 | `threat_level.h`, `result.h` | Plugin devolve `SAFE`, `NO_OPINION`, `SUSPICIOUS` ou `MALICIOUS` com resumo e informações; `NO_OPINION` não distingue "não aplicável" de "falhou" | B | INSPIRAR; o Cerberus já é mais fino |
| [Karton](https://github.com/CERT-Polska/karton/blob/10752cc293f3d192bc915d2aaa98e63ade5106a2/karton/core/task.py#L32-L81) · `10752cc` | BSD-3-Clause | `task.py` | Estados `Declared → Spawned → Started → Finished/Crashed`; linhagem `root_uid`, `parent_uid`, `orig_uid`; `headers` para roteamento e `payload_persistent` para a subárvore | B | INSPIRAR (OP-004) |
| [MWDB Core](https://github.com/CERT-Polska/mwdb-core/tree/0c249176e51d7d9e79d8dfe8a3100c50606e44dc/docs) · `0c24917` | AGPL-3.0 com exceção | Índice da documentação | Relações pai/filho entre objetos e atributos; nada além do que a F3 já projeta | C | MANTER |
| [Malhaus](https://github.com/toorandom/malhaus/blob/319e97dbba2f3e0de02901eead8af8c30dad0e01/README.md) · `319e97d` | MIT | README | Veredito por LLM com ferramentas; bloqueio de filtro de conteúdo tratado como "sinal malicioso"; limites de subcomponente reportados como lacuna de cobertura; assinatura do contêiner não limpa filho malicioso | C | REJEITAR veredito por LLM; o resto já existe |
| [ClamAV](https://github.com/Cisco-Talos/clamav/blob/fc11d725ccc7c9900ab1add88d790b4e7ae7debf/etc/clamd.conf.sample#L619-L755) · `fc11d72` | GPL-2.0 | `clamd.conf.sample` | `MaxScanTime`, `MaxScanSize`, `MaxFileSize`, `MaxRecursion`, `MaxFiles` e `AlertExceedsMax` (padrão desligado: estourar limite passa em silêncio) | A (config) | REJEITAR integração agora; conceito confirma OP-001 |
| [capa](https://github.com/mandiant/capa/blob/74114afae97392e1fc08f9ed41acbc88882b645c/capa/render/result_document.py#L692-L705) · `74114af` | Apache-2.0 (regras: Apache-2.0) | `result_document.py`, CHANGELOG | v10.0.0 (16/10/2026) é release com quebra; `ResultDocument` pydantic com `meta.version` e caminhos de regras; viv workspace por pickle passou a ser opt-in | B | INTEGRAR VIA ADAPTADOR (OP-007) |
| [FLOSS](https://github.com/mandiant/flare-floss/blob/3f21c8a28f816e764831ff9787e95820e904273e/floss/results.py#L294-L321) · `3f21c8a` | Apache-2.0 | `results.py` | `ResultDocument` com `metadata.version`, `analysis` e strings por tipo; pacote Windows de 33 MB | B | INTEGRAR VIA ADAPTADOR (OP-007) |
| Detect It Easy · `7394ce2` | MIT | só metadados | Já integrado (DiE 4.0.0, [EXP-08](../09-Experimentos/Ferramentas-Contidas.md)); sem releases no GitHub, versão vem de outro canal | D | MANTER |
| YARA-X · `dcf5b1f` | BSD-3-Clause | metadados, release | v1.23.0 é a versão local; `dotnet-module` já ativo | A (local) | MANTER |
| osquery · `b3677d2` | Apache-2.0 ou GPL-2.0 | licença, release 5.24.1 | Não auditado; segue como S6 opcional | D | EXPERIMENTAR DEPOIS |
| [Speakeasy](https://github.com/mandiant/speakeasy/blob/5155dadc17646d831395f8c6bab583f79def2aca/README.md) · `5155dad` | MIT | README, releases | **v2.1.0 saiu em 19/11/2026**; o plano H7 dizia "esperar uma 2.0.x". Relatório JSON com `runs`; instalação por pip | C | EXPERIMENTAR DEPOIS (OP-008) |
| CAPEv2 · `df08541` | GPL-3.0 (herdado do Cuckoo) | licença | Só importador offline de relatório faz sentido, após P3 | C | EXPERIMENTAR DEPOIS (H9) |
| [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024/blob/0ef753e81d98bf209f71b03cd331dfc190b5b54d/README.md) · `0ef753e` | Apache-2.0 (código) | README | 52 semanas de treino e 12 de teste, 6 tipos, desafio de 6.315 arquivos; downloads de 5 a 24 GB por parte | C | MANTER; desafio já usado |

## 4. Matriz comparativa

`sim`, `parcial`, `não`, `desconhecido`; a classe de evidência vem entre parênteses.

| Capacidade | Cerberus | MalChela | PRX-SD | HORUS | Assemblyline | AntiVirusAI | AetherAV |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Windows nativo | sim (A) | parcial: PWA exige Python (C) | parcial: sandbox stub (A) | sim (C) | não (C) | sim (C) | parcial (C) |
| Offline por padrão | sim (A) | não: VT e tiquery salvo Offline Mode (B) | parcial: VT opcional (C) | sim: rede só com `--enrich` (C) | parcial (C) | parcial: Gemini opcional (C) | desconhecido |
| Sem privilégio | sim (A) | sim (D) | não: tempo real e driver (C) | sim (C) | n/a | sim (C) | não: daemon (C) |
| PE, .NET e compactados | sim, PE/.NET/ZIP/7z/RAR (A) | sim, mais Mach-O e unpack (A) | parcial (B) | só PE (C) | sim, via serviços (C) | só PE (C) | parcial (B) |
| Cobertura tipada (não executado, falha, limite) | sim (A) | não (A) | não: limite vira limpo (A) | parcial: `UNKNOWN` (C) | parcial: erros tipados (B) | não (D) | não (D) |
| Score calibrado separado da decisão | sim (A) | não | não: corte fixo (A) | não (D) | n/a | parcial: limiar no teste (B) | não (B) |
| Isolamento do parser e das ferramentas | sim: LPAC/AppContainer + Job (A) | não (B) | não no Windows (A) | não (D) | contêineres (C) | não (D) | desconhecido |
| Histórico e casos | sim: SQLite (A) | parcial: pasta de caso (C) | não (D) | sim: caso + feed (A) | sim (C) | não (D) | desconhecido |
| Extensibilidade | parcial: manifesto de ferramentas (A) | sim: crates e PWA (B) | sim: WASM (C) | não | sim: serviços (B) | não | sim: plugins (C) |
| IA | explicação planejada, sem veredito (A, doc) | MCP opcional (C) | ONNX opcional (B) | não | MCP (C) | SHAP + Gemini (C) | crate LLM (C) |
| Licença do código | MIT OR Apache-2.0 declarada, sem arquivo (A) | MIT (A) | MIT OR Apache-2.0 (A) | MIT (A) | MIT (A) | nenhuma (A) | Apache-2.0 com texto a conferir (A) |
| Evidência independente de eficácia | protocolo pré-registrado (A) | não encontrada | não encontrada | não encontrada | não verificada | não reproduzível (B) | nenhuma publicada (C) |

## 5. Oportunidades de reúso

Nota de 0 a 100 = Σ peso × (nota do critério ÷ 5). Critérios na ordem: Adequação 25%, Segurança 25%, Windows/Rust 15%, Licença 15%, Maturidade 10%, Desempenho/UX 10%. É heurística de decisão, não medida.

| ID | Pendência · gate | Referência | Proposta mínima | Notas (A/S/W/L/M/D) | Nota | Categoria |
| --- | --- | --- | --- | --- | ---: | --- |
| OP-011 | `GAME-01`, `ML-02`, recalibrar Win32 | AntiVirusAI (vendor holdout, McNemar), HORUS | Sem novo dado: (a) reportar o limite por autor ao lado do limite por grupo; (b) avaliação por publicador ausente nos corpora já coletados; (c) McNemar pareado entre política com e sem ML nos mesmos arquivos; (d) auditoria de atalho por subsistema/tipo de PE. **Feito** em [EXP-09](../09-Experimentos/Gaming-Benchmark.md): mods .NET 0,124% por autor; 12 de 13 FPs em EXE (p ≈ 9×10⁻¹²); McNemar b = c = 0 nos benignos e recall pareado bloqueado pelo `DET-03`; fornecedor ausente já vale pela exclusão do EMBER2024 | 4/5/5/5/3/4 | 89 | INSPIRAR |
| OP-003 | ADR-019, executor do Studio | Assemblyline `schedules.py`, Karton | Primeiro executor = lista de estágios fixos (parse → regras → ML → ferramentas) com `accepts` por formato e orçamento por estágio, reaproveitando o roteador do ADR-018. DAG fica para quando houver dependência real entre ferramentas | 5/4/4/5/4/4 | 88 | INSPIRAR |
| OP-001 | `COV-01`, `DET-01` | PRX-SD `scan_file_oversized_returns_clean`, MalChela `missing_rules_directory_is_not_an_error`, ClamAV `AlertExceedsMax` | Auditar o catálogo e acrescentar só o que faltar: arquivo acima do orçamento, regras ausentes e timeout do YARA-X (plano mínimo) nunca resultam em `NoEvidenceDetected`. Modelo e ferramenta ausentes são estágios opcionais: ficam com estado tipado e, pelo ADR-017, não mudam a avaliação (já cobertos por `T-COV-01` e `T-TOOL-03`). **Feito:** `T-COV-02` | 3/5/5/5/4/4 | 86 | INSPIRAR |
| OP-002 | ADR-019, snapshot e cache | Assemblyline `result.py` | Identidade de resultado por objeto = SHA-256 + `engine_id` + versão do motor + versão da ferramenta + hash da configuração/regras/modelo + `policy_version`, com resultado parcial nunca reutilizado. Serve de chave para cache e para o snapshot do ADR-019 | 4/4/4/5/4/4 | 83 | INSPIRAR |
| OP-005 | F4 Projetos, F3 | HORUS `Change` | Projeção em Rust, sobre o `historico.sqlite` existente, que compara duas análises da mesma raiz e lista adicionados, alterados, restaurados, ausentes e mudança de avaliação. Sem tabela nova até medir | 4/4/4/5/3/5 | 83 | INSPIRAR |
| OP-014 | F4 exportação, Knowledge | MalChela rollup, HORUS CSV | Na exportação real, seção fixa "o que não foi executado" a partir de `stages`/`gaps`, e seções de julgamento deixadas em branco | 3/4/5/5/3/4 | 79 | INSPIRAR |
| OP-004 | Studio jobs, `AR-02` | Karton `task.py` | Ao criar fila e cancelamento, usar os estados de `ScanSession` já previstos em [Contratos](../03-Arquitetura/Contratos.md) e acrescentar só linhagem (`root`/`parent`) para reanálises derivadas | 3/4/4/5/4/3 | 76 | INSPIRAR |
| OP-009 | `COV-01` | MalChela `error.rs` | Mapear a causa da falha do YARA-X (timeout, entrada grande, erro de varredura) para um motivo estável no `gap`, sem mudar o contrato | 2/4/5/5/4/3 | 74 | MANTER (ajuste opcional) |
| OP-013 | Sentinel S6, Studio | Velociraptor artifacts | Se o catálogo de coletores crescer: descritor declarativo com parâmetros tipados, precondição por build e flag de APIs instáveis | 2/4/4/5/4/3 | 71 | EXPERIMENTAR DEPOIS |
| OP-007 | H5, `TOOL-01` | capa v10.0.0, FLOSS v3.2.0 | Seguir o ADR-016: manifesto fixado por SHA-256, LPAC primeiro, `ResultDocument` validado por versão e fixtures gravadas por versão | 4/3/3/4/5/2 | 70 | INTEGRAR VIA ADAPTADOR |
| OP-012 | `SEC-03`, K5 | PRX-SD `verify.rs`, AetherAV | Quando houver canal: assinatura Ed25519 destacada, com versão monotônica e expiração no metadado (subconjunto do TUF) | 2/4/4/5/3/3 | 69 | EXPERIMENTAR DEPOIS |
| OP-010 | H5, instaladores e mods | MalChela Unpack (MIT) | Medir antes, com os corpora locais: quantos mods usam Costura/PyInstaller/NSIS/Inno sem conteúdo visível. Só então decidir entre ferramenta contida e porta para o worker com fuzzing | 4/2/4/4/3/3 | 66 | EXPERIMENTAR DEPOIS |
| OP-006 | Sentinel `ProcessKey`, `WIN-01` | System Informer | Avaliar `ProcessSequenceNumber` como campo opcional; disponibilidade por build ainda não verificada | 2/4/?/5/3/3 | 63–69 (?) | EXPERIMENTAR DEPOIS |
| OP-008 | H7, `EMU-01` | Speakeasy v2.1.0 | Só atualizar a condição do plano ("esperar 2.0.x" já foi superada). Execução continua bloqueada | 2/2/2/4/3/2 | 48 | EXPERIMENTAR DEPOIS |

### Fichas das cinco primeiras

```yaml
id: OSS-OP-011
pendencia_cerberus: robustez das métricas de GAME-01 e da comparação com e sem ML
gates_adrs: GAME-01, ML-02, ADR-015
solucao_atual: limite por grupo (produto + versão) e bootstrap semanal; por autor calculado no lab mas não reportado
projeto_referencia: AntiVirusAI (README, thresholds.json), EXP-09
evidencias: C (externo); A (interno, Gaming-Benchmark.md)
classe_evidencia: C
alternativas: manter só por grupo; exigir independência por autor no critério (mudança de gate, pede decisão)
recomendacao: INSPIRAR
arquivos_locais_a_confirmar: lab/src/cerberus_lab (eval-game), docs/09-Experimentos/Gaming-Benchmark.md
licenca_e_obrigacoes: nenhuma (conceito)
risco_e_mitigacao: um número por autor acima de 0,1% pode ser lido como FAIL; reportar como sensibilidade, sem mudar o gate sem decisão
custo_integracao: baixo (análise dos dados existentes)
custo_manutencao: baixo
nota_ponderada: 89
dependencias: nenhuma
exige_treino: false
exige_download_pesado: false
exige_vm_ou_mantenedor: false (decisão do mantenedor só se o gate mudar)
criterios_de_aceite: tabela do EXP-09 com colunas por grupo e por autor; McNemar com p e tabela 2×2 nos corpora EXP-05 e EXP-09; resultado do publicador ausente por categoria
plano_de_reversao: remover colunas do relatório
status: FEITO — seção "Sensibilidade" do EXP-09 e tools/ml/sensibilidade_game01.py; gate GAME-01 inalterado
```

```yaml
id: OSS-OP-003
pendencia_cerberus: executor real do Studio
gates_adrs: ADR-019 (proposta), ADR-018, AR-01, DB-01
solucao_atual: roteador determinístico na CLI e grafo SVG simulado no protótipo
projeto_referencia: Assemblyline schedules.py L68-L84; Karton task.py
evidencias: B
classe_evidencia: B
alternativas: DAG genérico agora (custo de validação de ciclos, UI e cache maior); manter o roteador atual sem executor
recomendacao: INSPIRAR
arquivos_locais_a_confirmar: src/domain/policy.rs (roteador), src/scan.rs, docs/12-Studio/Arquitetura.md
licenca_e_obrigacoes: nenhuma (conceito)
risco_e_mitigacao: a UI de pipeline do protótipo sugere grafo livre; mostrar a lista de estágios como vista principal, que o dossiê já prevê como alternativa acessível
custo_integracao: médio
custo_manutencao: baixo
nota_ponderada: 88
dependencias: aprovação do ADR-019 ou emenda
exige_treino: false
exige_download_pesado: false
exige_vm_ou_mantenedor: true (decisão de ADR)
criterios_de_aceite: perfil rápido idêntico ao atual (eval compare sem mudança de Assessment); estágio não aceito registra not_applicable; orçamento esgotado registra budget_exceeded
plano_de_reversao: perfil rápido continua no caminho atual
status: PROPOSTA
```

```yaml
id: OSS-OP-001
pendencia_cerberus: provar que limite, erro e ausência nunca viram "sem evidência"
gates_adrs: COV-01, DET-01, ADR-017
solucao_atual: YARA-X com falha tira scanned_by (src/engines/yara.rs:96-102); stages tipados; T-COV-01
projeto_referencia: PRX-SD scanner.rs L458-L476; MalChela yara_scan.rs L185; ClamAV AlertExceedsMax
evidencias: A
classe_evidencia: A
alternativas: manter; já há boa parte coberta
recomendacao: INSPIRAR
arquivos_locais_a_confirmar: tests/cov.rs, tests/yara.rs, tests/ml.rs, tests/tool.rs, Catalogo-de-Testes.md
licenca_e_obrigacoes: nenhuma
risco_e_mitigacao: duplicar testes existentes; começar pela auditoria do catálogo
custo_integracao: baixo
custo_manutencao: baixo
nota_ponderada: 86
dependencias: nenhuma
exige_treino: false
exige_download_pesado: false
exige_vm_ou_mantenedor: false
criterios_de_aceite: para cada caso do plano mínimo, um T-ID que afirma Assessment diferente de NoEvidenceDetected e o motivo visível; para estágio opcional ausente, estado tipado sem mudança de avaliação
plano_de_reversao: remover testes
status: FEITO — T-COV-02 (sem regras, acima de max_file_bytes, timeout do YARA-X) PASS; política já coberta por T-POL-01; opcionais por T-COV-01 e T-TOOL-03
```

```yaml
id: OSS-OP-002
pendencia_cerberus: identidade de snapshot e cache por objeto
gates_adrs: ADR-019, DB-01, AR-04
solucao_atual: policy_version e scanned_by no relatório; sem cache
projeto_referencia: Assemblyline result.py L141-L162
evidencias: B
classe_evidencia: B
alternativas: snapshot só por análise, sem cache; cache por SHA-256 apenas (inseguro após trocar regra ou modelo)
recomendacao: INSPIRAR
arquivos_locais_a_confirmar: src/domain/contract.rs, src/domain/history.rs, docs/12-Studio/Contratos.md
licenca_e_obrigacoes: nenhuma
risco_e_mitigacao: chave que esquece um componente reaproveita resultado velho; derivar a chave da lista de componentes do snapshot, com teste que troca cada componente
custo_integracao: médio
custo_manutencao: baixo
nota_ponderada: 83
dependencias: OP-003 ou ADR-019
exige_treino: false
exige_download_pesado: false
exige_vm_ou_mantenedor: true (ADR)
criterios_de_aceite: trocar regra, modelo, ferramenta, configuração ou política invalida o cache; resultado parcial nunca é reaproveitado
plano_de_reversao: desligar o cache; o snapshot continua válido
status: PROPOSTA
```

```yaml
id: OSS-OP-005
pendencia_cerberus: comparar rodadas de uma pasta de mods ou jogo
gates_adrs: F4 Projetos, ADR-011, ADR-001
solucao_atual: histórico por análise; agrupamento por alvo no frontend
projeto_referencia: HORUS case_types.hpp L71-L80, case.hpp L340-L370
evidencias: A
classe_evidencia: A
alternativas: diff só no frontend (põe regra na UI, viola a separação); tabela nova de mudanças (adiar até medir)
recomendacao: INSPIRAR
arquivos_locais_a_confirmar: src/store/sqlite.rs, src/history.rs, frontend/src/features/projects/ProjectsPage.tsx
licenca_e_obrigacoes: nenhuma (conceito; HORUS é MIT, mas nada é copiado)
risco_e_mitigacao: identidade por caminho muda quando a pasta é movida; usar caminho relativo à raiz mais SHA-256, como o HORUS
custo_integracao: médio
custo_manutencao: baixo
nota_ponderada: 83
dependencias: busca por hash no desktop (pendência F4)
exige_treino: false
exige_download_pesado: false
exige_vm_ou_mantenedor: false
criterios_de_aceite: duas análises sintéticas da mesma raiz produzem as cinco classes de mudança; projeção igual na CLI e no desktop
plano_de_reversao: remover a projeção; dados não mudam
status: PROPOSTA
```

### Rejeitados, com motivo

| Item | Motivo | Reversível se |
| --- | --- | --- |
| PRX-SD ou AetherAV como base do motor | Residentes, sem cobertura tipada, sandbox Windows ausente (PRX-SD), métricas inexistentes | Surgir evidência independente e modo sob demanda |
| Código, modelo ou limiares do AntiVirusAI | Sem licença; modelo em pickle; limiar escolhido no teste | O autor publicar licença (o modelo continua inadequado) |
| Consultas a reputação (MalChela, HORUS, Malhaus) | Enviam hash ou URL a terceiros; contrariam o local por padrão | Recurso opcional explícito, com ADR e `SEC-02` |
| Veredito por LLM com ferramentas (Malhaus) | Contraria `LLM-01` e o ADR-007; trata bloqueio do provedor como sinal | Nunca no escopo atual |
| Integração com ClamAV | GPL-2.0 e base residente; sem ganho medido | `DET-03` mostrar lacuna que ele cubra |
| Mapear flags para ATT&CK (MalChela, HORUS) | Capacidade isolada não é detecção; capa já traz ATT&CK por regra | Vier junto com o adaptador do capa, como contexto |
| Emulação Unicorn em processo (AetherAV) | Licença a verificar e emulação fora da contenção do H7 | — |

## 6. Plano por custo e dependência

```mermaid
flowchart LR
  C0[Commitar trabalho em andamento] --> R[Release experimental]
  L[LICENSE na raiz] --> R
  W[Windows limpo e REL-01] --> R
  OP1[OP-001 regressões] --> R
  OP11[OP-011 métricas] --> G[Decisões de promoção ML]
  A19[ADR-019 revisado com OP-003 e OP-002] --> OP3[Executor por estágios]
  OP3 --> OP2[Cache e snapshot]
  H[Busca por hash no desktop] --> OP5[Feed de mudanças]
  DL[Aprovar ~69 MB capa/FLOSS] --> OP7[Adaptadores H5]
```

| Aba | Item | Responsável | Depende de | Mudança mínima | Risco | Aceite | Decisão |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **A · Código agora** | OP-001 | engenharia | nada | testes novos só onde faltar | duplicação | `T-COV-02` | **feito** |
| A | OP-005 | engenharia | busca por hash na UI | projeção Rust e comando Tauri | identidade por caminho | 5 classes em fixture | adotar após F4 |
| A | OP-009 | engenharia | nada | texto estável do motivo no `gap` | baixo | teste com timeout | opcional |
| **B · Testes leves** | OP-011 | lab | dados já coletados | análise e tabela no EXP-09 | leitura errada do gate | tabelas por autor e McNemar | **feito** |
| B | Paridade CLI/desktop das DLLs .NET em andamento | engenharia | commit do H5 YARA .NET | rodar `eval compare` e smoke | baixo | 0 mudança fora do esperado | adotar |
| **C · Pesados** | capa v10.0.0 (36 MB) e FLOSS v3.2.0 (33 MB) | mantenedor | aprovação de download | instalar pelo `cerberus tools install` | Python empacotado e LPAC incerto | `TOOL-01` por ferramenta | aguardar aprovação |
| C | Winget (~45 GB) para `GAME-01` nativo | mantenedor | volta a Criciúma | já planejado | volume | limite ≤ 0,1% por categoria | adiado |
| C | Speakeasy 2.1.0 (pip) | mantenedor | P3, `EMU-01` | — | emulação parcial | `EMU-01` | adiar |
| **D · Manuais** | Titular e arquivos `LICENSE` | mantenedor | nada | criar `LICENSE-MIT` e `LICENSE-APACHE` | jurídico | arquivos na raiz e no pacote | decidir |
| D | Revisar ADR-019 com OP-002 e OP-003 | mantenedor | nada | emenda | baixo | ADR aprovado | decidir |
| D | Windows limpo, `WIN-01` multi-build, Narrador e zoom 200%, queda de energia em VM | mantenedor | pacote candidato | — | — | gates | já pendentes |
| **E · Bloqueios** | `DET-03`, `FUS-01`, `EMU-01`, `LLM-01`, `SEC-03`, P3/H9 | — | conforme [critérios](../06-Qualidade/Criterios-de-Aceite.md) | nenhuma desta pesquisa os destrava | — | — | manter |
| **F · Release** | Escopo mínimo | mantenedor | C0, LICENSE, `REL-01`, `SEC-02` | CLI + desktop (scan, histórico, grafo); Sentinel S1–S4 marcado experimental | telas simuladas confundirem o usuário | notas de release com escopo testado | decidir o destino das telas simuladas |

A release não precisa de H5–H9, executor do Studio, Knowledge real nem das oportunidades C. As telas de Quarentena, Knowledge e Studio usam dados simulados ou locais. Ocultá-las ou rotulá-las como prévia é decisão do mantenedor.

## 7. Licenças e riscos

| Origem | Licença verificada | Forma de uso proposta | Obrigação ou risco |
| --- | --- | --- | --- |
| Cerberus | `MIT OR Apache-2.0` no `Cargo.toml`, sem arquivo | — | Sem `LICENSE`, a declaração não acompanha o código distribuído. Bloqueia F5 na prática |
| MalChela, HORUS, Assemblyline, System Informer, Malhaus | MIT | conceito | nenhuma (nada copiado) |
| PRX-SD | MIT OR Apache-2.0 | conceito | importação ClamAV traria termos próprios das assinaturas |
| AetherAV | Apache-2.0 declarada; texto do LICENSE incompleto ou alterado (D) | conceito | Unicorn possivelmente GPL-2.0 |
| Karton | BSD-3-Clause | conceito | nenhuma |
| capa e FLOSS | Apache-2.0; regras do capa Apache-2.0 | binário externo instalado pelo usuário | NOTICE; dependências empacotadas pelo PyInstaller não conferidas; fora do pacote de release (ADR-016) |
| Manalyze, CAPE | GPL-3.0 | conceito | não incorporar |
| ClamAV | GPL-2.0 | nenhum | não incorporar |
| Velociraptor, MWDB | AGPL-3.0 | conceito | não incorporar |
| osquery | Apache-2.0 ou GPL-2.0 | futuro adaptador opcional | escolher Apache-2.0 se usado |
| AntiVirusAI | nenhuma | nenhuma | todos os direitos reservados por padrão |
| EMBER2024 | Apache-2.0 no código; dados com termos próprios | já em uso no lab | licença do dataset antes de distribuir modelo (ADR-015) |

**Riscos do processo de pesquisa.** Leitura parcial: só os arquivos citados foram lidos, e nenhum teste externo foi executado. Contagens de estrelas, regras e métricas dos READMEs não foram verificadas. Conteúdo de terceiros com instruções a agentes (`.claude-plugin/` do MalChela) foi tratado como dado. Esta pesquisa não é parecer jurídico.

## 8. ADRs propostos

| Proposta | Decisão sugerida | Alternativas | Consequência | Critério de aprovação |
| --- | --- | --- | --- | --- |
| Emenda ao ADR-019 · executor por estágios | O primeiro executor do Studio é uma lista ordenada de estágios com aceitação por formato e orçamento por estágio; DAG só quando uma ferramenta consumir a saída de outra | DAG genérico agora; nenhum executor | Menos UI e validação; o grafo SVG vira visualização da lista | `eval compare` sem mudança no perfil rápido; `COV-01` |
| Emenda ao ADR-019 · identidade de resultado | Chave por objeto = SHA-256 + motor + versões + hash de configuração/regras/modelo + versão da política; parcial nunca reutilizado | Cache por SHA-256 apenas; sem cache | Cache seguro após troca de regra ou modelo | Teste que troca cada componente e invalida |
| Nova decisão (só se OP-010 medir lacuna) · desempacotamento estático | Desempacotar Costura/PyInstaller/instaladores em ferramenta contida ou no worker, com orçamento e dedup | Não desempacotar; usar só DiE para identificar | Mais cobertura em mods e instaladores, nova superfície de parser | Medição nos corpora locais e fuzzing |

Nenhum ADR novo é necessário para OP-001, OP-005, OP-009 e OP-011.

## 9. Encerramento e decisões pendentes

| Critério do briefing | Situação |
| --- | --- |
| Baseline confirmada em código e docs, com divergências | Feito (seção 2) |
| P0 revisados com permalinks | Feito; Assemblyline sem leitura de testes |
| Licenças conferidas para toda sugestão de incorporação | Nenhuma incorporação proposta; licenças listadas (seção 7) |
| Matriz separa anúncio, inspeção e teste | Feito; nada testado (`NOT RUN`) |
| Cada oportunidade ligada a pendência, com opção de não adotar e aceite | Feito (seção 5) |
| Pesados, VM e decisões humanas separados | Feito (seção 6, abas C e D); nada executado |
| Primeira release sem módulos futuros | Feito (aba F) |
| Termina com recomendações, sem implementação | Feito |

**Decisões que exigem aprovação do mantenedor.**

1. Corrigir a nota do painel que ainda chama a promoção do .NET de "não commitada" e manter a árvore limpa antes de qualquer tag.
2. Confirmar titular e criar `LICENSE-MIT` e `LICENSE-APACHE`.
3. Autorizar OP-001 e OP-011 (sem download, sem treino).
4. Revisar o ADR-019 com as emendas de OP-002 e OP-003.
5. Autorizar ou adiar o download de capa v10.0.0 e FLOSS v3.2.0 (~69 MB) para H5.
6. Definir se as telas simuladas entram na primeira release ocultas ou como prévia.
7. Atualizar o plano H7 para Speakeasy 2.1.0 ou manter a espera.
