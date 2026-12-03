---
id: ACOMPANHAMENTO-FASES
title: Acompanhamento das fases e planos do Cerberus
status: vigente
owner: engenharia
updated: 2026-11-20
---

# Acompanhamento das fases e planos do Cerberus

[Portal](../00-Inicio/Home.md) · [Roadmap](../07-Planejamento/Roadmap.md) · [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md) · [Catálogo de testes](../06-Qualidade/Catalogo-de-Testes.md) · [Registro de ADRs](../08-ADRs/Registro.md)

**Atualizado em 20/11/2026.** Este painel consolida o estado de execução de todos os planos do repositório em um só lugar: trilha principal do produto (**F0–F5**), classificador estático e arquitetura híbrida (**P1 / P5 · H0–H9**), **Cerberus Sentinel (P2 · S0–S6)**, **Cerberus Studio**, **Cerberus Knowledge (P4 · K0–K8)** e isolamento avançado (**P3**).

Caixas marcadas indicam entregas ou verificações com evidência registrada, dentro do escopo indicado. Caixas abertas mostram trabalho pendente, planejado ou bloqueado. Os gates oficiais e suas condições ficam nos [critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md).

> [!NOTE] Alterações locais em andamento no workspace
> Esquema `0.11.0` ([Contratos](../03-Arquitetura/Contratos.md)): o relatório traz o perfil e as etapas de ferramenta trazem versão e duração. Política `0.7.0`: só o booster `.NET` validado no `GAME-01` decide, e só até `Suspicious` em DLL `.NET`; o resto do ML segue em *shadow mode*. Modelos entram no computador por `cerberus models install` (`T-CLI-06`), fora do pacote da release.

## Visão consolidada dos planos

| Frente e plano | Estado atual | Entregue e evidenciado | Próximo passo / bloqueio principal |
| --- | --- | --- | --- |
| **F0 · Fundação** ([Portal](../00-Inicio/Home.md)) | Concluída no escopo inicial | Vault, `ADR-001`, matriz crítica, fluxo de skills e relatório de validação (`DOC-01`, `DOC-02`, `SK-01`). | `SK-02` (sessões limpas) e abertura nativa no Obsidian (`NOT TESTED`). |
| **F1 · Fatia de análise** ([EXP-01](../09-Experimentos/Primeira-Fatia.md)) | Concluída no escopo inicial | CLI, PE/ZIP, worker Windows em AppContainer LPAC + Job Object, fuzzing (`AR-01`, `DET-01`, `SEC-01`, `PERF-01` baseline). | Cancelamento e uma análise por vez entregues (`AR-02` PASS sem fila). |
| **F2 · Detecção estática** ([Plano 7z/RAR](../07-Planejamento/Plano-7z-RAR.md)) | Plano mínimo entregue | Hash, YARA-X (`cerberus-base`), `corpus init`, Authenticode (`ADR-012`), 7z/RAR no worker (`ADR-013`), `DET-02` provisório em 8.000 benignos + 1.886 PEs de jogos. | `DET-03` (`BLOCKED`, sem corpus autorizado de malware) e corrida longa do `libFuzzer` em 7z/RAR (alvos ligados, 5 min sem falhas; 2 h no B5). |
| **F3 · Histórico e grafo** ([Plano F3](../07-Planejamento/Plano-F3.md)) | Histórico e grafo por projeção entregues | Porta Rust, SQLite (`historico.sqlite` v2 com `graph_cursors`), CLI (`scan --history`, `history list/show/hash/graph`), projeção Rust compartilhada com o Tauri (`src/domain/graph.rs`), `EXP-02` e benchmark de grafo no orçamento, `eval import` (`ledger.sqlite`), `DB-01` e `AR-04` PASS na F3. | `scan --history` ponta a ponta (`PERF-01`), queda física de energia em VM/hardware (`DB-02` parcial; backup e restore entregues em `T-BKP-01`). |
| **F4 · Desktop** ([Plano F4](../07-Planejamento/Plano-F4.md) · [Plano Chat](../07-Planejamento/Plano-Chat-do-Prototipo.md)) | App funcional e redesenhado | Shell Tauri 2 + React (`frontend/`), paridade de relatório (0.7.0 a 0.11.0) e de grafo com a CLI, perfis/modelos instalados e busca por hash/limpeza na UI (`T-GUI-02`), histórico local, ACL de 17 comandos e CSP, `package_release.ps1`, `abrir-cerberus.bat` e novas telas (`Projetos`, `Companheiros`, `Inspetor 0.9.0`, `Sentinel`, `Studio`). | Teste do pacote em Windows limpo, primeira tag `v*`, `SEC-02` completo e acessibilidade manual (`UX-DESKTOP-01`). |
| **F5 · Distribuição** ([Roadmap](../07-Planejamento/Roadmap.md)) | Aguardando F4 | Scripts de empacotamento, `THIRD_PARTY_NOTICES.md`, SBOMs (`LicenseRef-UnRAR`) e workflow rascunho prontos. | Fechar `SEC-01`, `SEC-02` e `REL-01` (`BLOCKED`), validar atestação (exige repo público) e publicar release no GitHub. |
| **P1 & P5 · ML + Arquitetura híbrida** ([Plano híbrido](../07-Planejamento/Plano-Arquitetura-Hibrida.md)) | H0–H3 entregues; H4 com `ML-01..03` fechados | `PeInfo` + `stages` (`0.9.0`), DiE 4.0.0 em AppContainer (`EXP-08`), roteador e 4 perfis na CLI (`0.6.0`), modelos Win64/Win32/.NET calibrados (`EXP-10`, `EXP-11`), `ML-01..03` PASS (`EXP-12`, `EXP-13`), `GAME-01` rodada 2 PASS em `.NET` mods (`EXP-09`). | Volume de jogos nativos no `GAME-01`, recalibrar limiar Win32, perfis no desktop e fatias `H5`–`H9` (`capa`, `FLOSS`, `Structure`/`Fusion`, `Speakeasy`, LLM e CAPE). |
| **P2 · Cerberus Sentinel** ([Plano Sentinel](../07-Planejamento/Plano-Sentinel.md)) | S0–S4 ampliados em Rust nativo (sem dependências externas) | Domínio `ProcessKey`, coletores Win32/COM próprios (`Toolhelp32` processos e módulos, `VirtualQueryEx`, SCM serviços e drivers, TCP/UDP, cache DNS, Registro `Run`/`Winlogon`/`IFEO`, `INetFwPolicy2`, `Schedule.Service`, WMI `root\subscription`), `sentinel.sqlite`, `SFC`/`DISM`/`FIM`, `.evtx`/Event Log via `wevtapi.dll`, correlação e explorador `#/sentinel` (`T-SENT-01..07`). | Matriz multi-build Windows 10/11 para fechar `WIN-01` integralmente, assinatura contínua opcional e executar `S5` (`lab/sentinel/`) e `S6` (`ETW` adiado até medir custo; `osquery` avaliado e descartado no [Plano Sentinel](../07-Planejamento/Plano-Sentinel.md)). |
| **Cerberus Studio** ([Dossiê Studio](../12-Studio/Studio.md) · [Entrega](../12-Studio/Entrega.md)) | R0 documental + protótipo UI entregues | Dossiê completo (`15` entregáveis, `studio-v1.schema.json` validado com 11 exemplos/11 rejeições), `ADR-019` proposto e `#/studio` com 10 módulos navegáveis e testados (`studio.test.ts`, `studio.e2e.ts`). | Aprovar `ADR-019`, construir catálogo em leitura Rust (etapa Fundação), persistência `studio.sqlite` e snapshots (Curto prazo), executor real de DAG e integrações pendentes ([Interface](../12-Studio/Interface.md)). |
| **P4 · Cerberus Knowledge** ([Roadmap K0–K8](../11-Knowledge/Roadmap.md)) | K0–K2 descongelados em 20/11/2026, sem modelos; K3–K8 congelados | Visão, arquitetura, segurança, `ADR-005` a `007`, critérios `KN-AC01..10`, validação documental K0 e protótipo simulado em `#/knowledge` (conversas, IndexedDB, fonte). | [Experimento K0](../11-Knowledge/Experimento-K0.md) registrado; próximo é o `K1` (coleção oficial) e o `K2` (busca FTS5). `K3`–`K8` seguem congelados. |
| **P3 · Isolamento avançado** ([Roadmap](../07-Planejamento/Roadmap.md)) | ADR proposto | Fronteiras e ameaças registradas no [modelo de ameaças](../04-Seguranca/Modelo-de-Ameacas.md) e [ADR-021](../08-ADRs/ADR-021-Isolamento-Avancado-em-Laboratorio.md) proposto, com protocolo de sondas benignas. | Aprovação do ADR-021 (D4) e validação da fronteira na VM (D9), pré-requisito de `H9`/CAPE e `DET-03`. A v1 não depende do P3. |

---

## Produto · F0 a F5

### F0 · Fundação — concluída no escopo inicial

- [x] Definir o escopo do scanner, os contratos iniciais, o modelo de ameaças e a regra de manter as decisões de negócio em Rust. [Portal de engenharia](../00-Inicio/Home.md) · [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md)
- [x] Validar estrutura, navegação, diagramas e descoberta das skills iniciais. [Relatório de validação](../06-Qualidade/Relatorio-de-Validacao-Inicial.md)
- [ ] Exercitar as skills em sessões independentes (`SK-02`) e abrir o vault no Obsidian nativo. Ambos seguem `NOT TESTED`. [Cenários](../06-Qualidade/Cenarios-das-Skills.md) · [Relatório de validação](../06-Qualidade/Relatorio-de-Validacao-Inicial.md)

### F1 · Primeira análise — concluída no escopo inicial

- [x] **F1a** Entregar a primeira análise via CLI com PE/ZIP, evidências, lacunas de leitura e relatório JSON. [EXP-01](../09-Experimentos/Primeira-Fatia.md)
- [x] **F1b** Isolar o parser em worker Windows em AppContainer LPAC + Job Object, validar a contenção e estabelecer a referência de desempenho (`AR-01`, `DET-01` e `SEC-01` PASS na matriz registrada; `PERF-01` baseline fixada). [EXP-01](../09-Experimentos/Primeira-Fatia.md) · [ADR-009](../08-ADRs/ADR-009-Contencao-do-Worker.md) · [EXP-03](../09-Experimentos/Fuzzing.md)
- [x] Cancelamento de análise (`AR-02`, 20/11/2026): uma análise por vez na janela e `scan_cancel` conferido antes de cada arquivo e ferramenta; a cancelada não grava no histórico; espera após o pedido de 7 a 35 ms (`T-WRK-04`, `T-GUI-02`, smoke no app real). Fila concorrente segue fora até ter política explícita (ADR-002).

### F2 · Detecção estática — plano mínimo entregue

- [x] Entregar lista de hashes, pacote base YARA-X (`rules/cerberus-base.yar`) e `cerberus corpus init`. [Roadmap](../07-Planejamento/Roadmap.md) · [EXP-04](../09-Experimentos/Pacote-de-Regras.md)
- [x] Medir falsos alarmes no corpus benigno: 0 ameaças em 8.000 benignos (`4.843` do Windows e `3.157` mods, com 1 suspeito no MSI do Gale) e 0 suspeitos em `1.886` PEs de jogos (`EXP-09`). `DET-02` tem aceite provisório. [EXP-04](../09-Experimentos/Pacote-de-Regras.md) · [EXP-05](../09-Experimentos/Corpus-de-Mods.md) · [EXP-09](../09-Experimentos/Gaming-Benchmark.md)
- [x] Entregar verificação Authenticode offline para PE (`ADR-012`) e leitura de 7z (`sevenz-rust2`) e RAR (`unrar`) no worker (`ADR-013`), reavaliando o corpus de mods e registrando as obrigações da licença do UnRAR em `THIRD_PARTY_NOTICES.md`. [Plano 7z/RAR](../07-Planejamento/Plano-7z-RAR.md) · [ADR-012](../08-ADRs/ADR-012-Assinatura-Authenticode.md) · [ADR-013](../08-ADRs/ADR-013-Leitura-de-7z-e-RAR.md)
- [ ] Fechar a avaliação de eficácia por formato e família (`DET-03`, `BLOCKED` até existir corpus autorizado com rótulos independentes). [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)
- [x] Ligar o `libFuzzer` a 7z e RAR (`EXP-03`, A11): `parse_7z` com a cópia do `sevenz-rust2` sem `cdylib` e `parse_rar` com o UnRAR real compilam no CI (`T-FUZ-03`). Corrida de 5 minutos por alvo sem falhas. O UnRAR roda sem instrumentação de cobertura, e a corrida de 2 horas fica para o B5. [EXP-03](../09-Experimentos/Fuzzing.md)
- [x] CI de frontend, shell e fuzz e `cargo-deny` (A26): verde no GitHub Actions em 20/11/2026 (commit `2e23ff0`): Rust, frontend e shell desktop, build dos alvos de fuzz, `cargo-deny` nos dois manifestos e documentação. O `deny.toml` registra duas exceções justificadas: o Marvin Attack (`rsa` rc via `yara-x`, que só verifica assinaturas com chave pública; o `rsa` 0.10.0 estável não compila com o `yara-x` 1.23) e o `bincode` sem manutenção. As duas devem ser revistas quando sair um `yara-x` novo.

### F3 · Histórico e grafo — histórico e projeção de grafo entregues

- [x] **F3.1 a F3.3** Entregar a porta de histórico em Rust, o adaptador SQLite (`historico.sqlite` v2 com `graph_cursors`), a projeção reproduzível de grafo (`src/domain/graph.rs`, direção padronizada `evidence → subject` em `observado em`) e os comandos `scan --history` e `history list/show/hash/graph`. `DB-01` PASS no escopo da F3. [Plano da F3](../07-Planejamento/Plano-F3.md) · [ADR-011](../08-ADRs/ADR-011-Historico-em-SQLite.md)
- [x] **F3.4** Verificar reabertura após interrupção, migração v1→v2, integridade da projeção e do cursor contra o JSON, replay com duplicatas/ressincronização após lacuna e falta de espaço emulada (`DB-02` e `AR-04` parciais). [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)
- [x] **F3.5 e F3.6** Cumprir o orçamento do `EXP-02` (com consulta estrutural na busca por hash e benchmark de projeção/vizinhança do grafo em relatórios de 500 objetos / 1.500 nós) e importar rodadas de avaliação no banco de engenharia separado (`ledger.sqlite`) via `cerberus eval import`. [EXP-02](../09-Experimentos/Benchmark-de-Persistencia.md) · [ADR-008](../08-ADRs/ADR-008-Ledger-de-Avaliacao.md)
- [ ] Validar `scan --history` de ponta a ponta para desempenho (`PERF-01`), além de queda física de energia (VM ou hardware). Backup e restore entregues (`cerberus backup`/`restore`, `T-BKP-01`). [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md) · [ADR-003](../08-ADRs/ADR-003-Persistencia-e-Grafo.md) O desempenho de ponta a ponta já passa: +7 a 8% no p95 com histórico no EXP-09 (`T-EVAL-04`).

### F4 · Desktop — shell funcional e novas telas entregues; validação de pacote pendente

- [x] **F4.1 e F4.2** Validar paridade com o relatório da CLI (`0.7.0` até `0.9.0`) e executar análises reais no shell Tauri 2 com worker embutido (`T-GUI-01`, `abrir-cerberus.bat`). [Plano da F4](../07-Planejamento/Plano-F4.md) · [ADR-014](../08-ADRs/ADR-014-Shell-Desktop-Tauri.md)
- [x] **F4.3 e F4.4** Gravar e reabrir análises antigas em `%LOCALAPPDATA%\Cerberus\historico.sqlite`, aplicar CSP local e gerar ACL explícita de comandos em `build.rs` e `capabilities/default.json` (iniciada com os 3 comandos de scan/histórico testados em `desktop_smoke.cjs` e estendida depois para incluir os 4 comandos do Sentinel). [Plano da F4](../07-Planejamento/Plano-F4.md)
- [x] **Redesign e novas telas do frontend** ([README do frontend](../../frontend/README.md)):
  - Dashboard pixelado (`atkinson-hyperlegible` + `silkscreen`), gráficos de cobertura e atividade semanal (`DashboardPage.tsx`);
  - **Projetos** (`#/projetos`, agrupamento automático por alvo e projetos manuais);
  - **Companheiros** (`#/companheiros`, seis gatinhos — Momo, Sumi, Yuki, Tora, Kuro e Nori — com seis poses em pixel art);
  - **Andamento real da análise** (canal `scan_files` → janela: arquivo atual, etapa, perfil e modelos; barra pelo total de arquivos) e **dado sem código** reconhecido pelo conteúdo ([ADR-023](../08-ADRs/ADR-023-Dados-sem-Codigo.md), contrato 0.12.0, `T-DATA-01`);
  - **Resultado e Inspetor 0.9.0** (`ResultPage.tsx`, `GraphPanel.tsx` com mapa SVG ortogonal, `InspectorDialog.tsx` exibindo estrutura PE e estágios tipados);
  - **Biblioteca & Chat** (`#/knowledge`, novas conversas, histórico local em IndexedDB e opção de fonte ao digitar; [Plano do chat](../07-Planejamento/Plano-Chat-do-Prototipo.md));
  - **Sentinel** (`#/sentinel`, conectado via `TauriSentinelPort` no desktop; reabre a última captura com a postura, histórico com exclusão por captura ou total e filtro "Para revisar", `T-SENT-11`) e **Studio** (`#/studio`, 10 áreas locais; [Interface](../12-Studio/Interface.md));
  - **Quarentena** real no desktop ([ADR-022](../08-ADRs/ADR-022-Quarentena-Real.md): automática opcional e desligada, só ameaça identificada, restaurar e excluir com confirmação; `T-QUAR-01`, `T-GUI-04`) e **Configurações**.
- [x] **F4.5** Empacotamento com binários, `THIRD_PARTY_NOTICES.md`, três SBOMs CycloneDX (`LicenseRef-UnRAR`) e `SHA256SUMS` via `tools/package_release.ps1` e workflow de release (aprovado em execução manual no GitHub Actions). [Plano da F4](../07-Planejamento/Plano-F4.md)
- [ ] Testar o pacote candidato em Windows limpo (`NOT TESTED`) e criar a primeira tag `v*` para gerar o rascunho da release. A conferência automática do pacote existe (`tools/verificar_pacote.ps1`, `T-REL-01`, no `release.yml`); o teste em Windows limpo segue pendente por falta de VM.
- [ ] Pendências funcionais e de qualidade na janela: `SEC-02` completo (redação da exportação e dados sentinela já passam em `T-PRIV-01`/`T-HIST-05`, e o `desktop_smoke.cjs` cobre perfil, hash, exportação redigida e apagar no app real; a rede por processo mostrou o Cerberus só no loopback e o runtime WebView2 conectando à Microsoft logo ao abrir, declarado nas [notas da release](../../NOTAS-DE-RELEASE.md) por decisão do mantenedor (ADR-014); o histórico ligado por padrão foi confirmado; telas simuladas mostram selo, `tests/simulated.test.ts`), avaliação manual com Narrador + zoom 200% e teste de compreensão com público-alvo (seleção de perfis, modelos instalados via `cerberus models install`, busca por hash e limpeza de histórico já integrados na UI; [Validação do protótipo](../06-Qualidade/Validacao-do-Prototipo-Desktop.md)).

### F5 · Distribuição pública — aguardando pré-requisitos da F4

- [ ] Fechar `SEC-01`, `SEC-02` e `REL-01` (atualmente `BLOCKED`) sobre o pacote candidato, documentando edições do Windows e formatos testados. [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)
- [ ] Validar a atestação de proveniência (fica indisponível enquanto o repositório for privado). [Plano da F4](../07-Planejamento/Plano-F4.md)
- [ ] Publicar a primeira versão pelo GitHub Releases com binários, `SHA256SUMS`, atestação, SBOMs, `THIRD_PARTY_NOTICES.md` e notas de release. [Roadmap](../07-Planejamento/Roadmap.md) · [ADR-013](../08-ADRs/ADR-013-Leitura-de-7z-e-RAR.md)

---

## Pesquisa e Arquitetura Híbrida · P1 e P5 (`H0` a `H9`)

O classificador estático (**P1**, [ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md)) convergiu com as fatias iniciais da **Arquitetura Híbrida (P5)** ([Plano H0–H9](../07-Planejamento/Plano-Arquitetura-Hibrida.md), [Arquitetura Híbrida](../03-Arquitetura/Arquitetura-Hibrida.md)): **H0 a H3 entregues**, e **H4** com `ML-01` a `ML-03` fechados nos três domínios, restando o volume de jogos nativos para o `GAME-01`.

### P1 / H4 · Classificadores estáticos (EMBER2024 + LightGBM)

- [x] **Paridade de features (`EXP-06`)**: extrator Rust (`src/parsers/pe_features.rs`, 2.568 colunas EMBER v3 com 174 `MISSING`) com 0 divergências nas 2.394 colunas reproduzidas contra o oráculo oficial (`T-FEAT-04`). [EXP-06](../09-Experimentos/Paridade-de-Features.md)
- [x] **Modelos por domínio e calibração (`EXP-07`, `EXP-10`, `EXP-11`)**: splits temporais conferidos por SHA-256 para `Win64` (`splits_v1`), `Win32` (`splits_win32_v1`) e `Dot_Net` (`splits_dotnet_v1`); trava de interseção contra modelos externos (`EXP-07`); três boosters LightGBM exportados (`models/lgbm-ember2024-g1`, `win32-g1`, `dotnet-g1`) com tabela isotônica e faixa de revisão, roteados por `Domain` (`pe64`, `pe32`, `dotnet`) no núcleo.
- [x] **Fechamento `ML-01` e `ML-03` (`EXP-12`)**: 0 grupos proibidos e 100% de proveniência em 2,88 milhões de linhas (`ML-01` PASS); inferência Rust idêntica bit a bit em 60.000 vetores, 0 divergências em 1.731 PEs e overhead p95 de +8% após otimização e paralelização no worker (`ML-03` PASS). [EXP-12](../09-Experimentos/Fechamento-ML.md)
- [x] **Fechamento `ML-02` (`EXP-13`)**: protocolo pré-registrado e abertura única do teste selado — G1 (`87,2%` recall, `0,09%` FPR), Win32 (`88,6%`, `0,11%`) e .NET (`79,1%`, `0,13%`) aprovados com o braço sem ML definido como "nenhuma detecção" (`ML-02` PASS com essa limitação declarada). [EXP-13](../09-Experimentos/Protocolo-ML-02.md)
- [x] **`GAME-01` rodadas 1 e 2 (`EXP-09`)**: em software ligado a jogos, as regras atuais fazem `0/1.886` PEs; na rodada 2 (6.000 pacotes Thunderstore), o modelo `.NET` passa em mods (`3.175` pacotes, `0` FP, limite `0,094%`) e `Windows` passa (`0,022%`), mas `Mods` somando os domínios falha por 1 FP do G1 (`BuyableShotgun0.dll`) e as categorias nativas de jogos continuam com volume insuficiente (`2` a `14` grupos). [EXP-09](../09-Experimentos/Gaming-Benchmark.md)
- [ ] **Pendências para promover o ML fora de shadow (`H4 resto`)**: obter fonte com volume suficiente de produtos de jogos nativos para o `GAME-01`, recalibrar o limiar do Win32 pela deriva temporal mensal observada no `EXP-13`, avaliar Venn–Abers / rejeição conformal e rodar `G2`–`G6` em `lab/README.md` apenas quando houver ganho pareado.

### P5 · Fatias H0 a H9 ([Plano da arquitetura híbrida](../07-Planejamento/Plano-Arquitetura-Hibrida.md))

- [x] **H0** Documentação base, pesquisa de camadas e modelos, `ADR-016` a `ADR-018`, `EXP-09` e critérios novos (`COV-01`, `TOOL-01`, `GAME-01`, `FUS-01`, `EMU-01`, `LLM-01`).
- [x] **H1** Estrutura PE estendida no relatório (entropia por seção, exports, overlay, `.NET`, Rich, recursos e anomalias) e `Subject.stages` tipado no contrato `0.9.0` e no Inspetor do frontend (`COV-01` parcial). [ADR-017](../08-ADRs/ADR-017-Risco-Confianca-Cobertura.md) · [Contratos](../03-Arquitetura/Contratos.md)
- [x] **H2** Sandbox por ferramenta AppContainer, `cerberus tools install/list`, `scan --profile completo` e DiE 4.0.0 em AppContainer comum (`lpac: false`, shadow, `TOOL-01` PASS). [EXP-08](../09-Experimentos/Ferramentas-Contidas.md) · [ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md)
- [x] **H3** Perfis `rapido`, `inteligente`, `completo` e `personalizado` na CLI com roteador determinístico na política `0.6.0`. Desde 20/11/2026 o desktop oferece rápido, inteligente e completo pelo mesmo `scan::tool_set_for` (`T-GUI-02`). [ADR-018](../08-ADRs/ADR-018-Roteamento-e-Fusao.md)
- [x] **H4 (núcleo e avaliação)** Win32, .NET, calibração isotônica, `ML-01..03` e `GAME-01` rodada 2 entregues; pendências listadas em **P1 / H4** acima.
- [ ] **H5 · Ferramentas capa, FLOSS e YARA `.NET`**: regras YARA-X com módulo `dotnet` entregues (CRB-0010..0013, `T-YARA-04`); desde 20/11/2026 o núcleo escolhe o leitor pelo `adapter` (`die`, `capa`, `floss`), aceita variáveis só da lista permitida e recusa cotas acima de 180 s, 16 MiB, 1 GiB e 2 processos, com leitores limitados de capa e FLOSS (`T-TOOL-05`, `T-CAPA-01`, `T-FLOSS-01`). Falta baixar capa 10.0.0 e FLOSS 3.2.0 (com sua autorização), passar `TOOL-01` com cada um e medir FP nos corpora; filhos de contêiner seguem fora.
- [ ] **H6 · Structure e Fusion**: experimento de anomalia estrutural e meta-modelo de fusão *out-of-fold* (`FUS-01`, hoje `BLOCKED`).
- [ ] **H7 · Emulação experimental**: `Speakeasy` 2.x contido sem rede, reanalisando dumps na camada 1 (`EMU-01`, hoje `BLOCKED`). A 2.0.0 e a 2.1.0 já saíram (17 e 19/11/2026). Decidido esperar até 15/12/2026 por uma versão sem correções há quatro semanas; pré-requisitos em [Camadas de detecção](../02-Pesquisa/Camadas-de-Deteccao.md).
- [ ] **H8 · LLM explicativa**: integração no Knowledge (`K3`/`K6`, Ollama externo sem ferramentas) sujeita a `LLM-01` (`BLOCKED`).
- [ ] **H9 · Relatórios dinâmicos CAPE**: importação de relatórios de laboratório dedicado após `P3`. *(Ghidra e ILSpy seguem em pesquisa e só entram com ADR próprio se H5 mostrar lacuna.)*

---

## Cerberus Sentinel · P2 (`S0` a `S6`)

Plano em [Plano-Sentinel.md](../07-Planejamento/Plano-Sentinel.md) e fronteiras no [ADR-020](../08-ADRs/ADR-020-Sentinel-Telemetria-e-Fronteiras.md), executando em paralelo ao scanner estático sem alterar `historico.sqlite` nem `ScanReport`.

- [x] **S0 · Auditoria e arquitetura**: auditoria de reúso/licenças (Sysinternals fora de redistribuição), [ADR-020](../08-ADRs/ADR-020-Sentinel-Telemetria-e-Fronteiras.md), [Plano Sentinel](../07-Planejamento/Plano-Sentinel.md) e ameaças no [modelo de ameaças](../04-Seguranca/Modelo-de-Ameacas.md).
- [x] **S1 · Snapshots Win32, `sentinel.sqlite` e UI**: contratos em `src/domain/sentinel.rs`, identidade `ProcessKey` contra reúso de PID, coletores dinâmicos (`Toolhelp32`, serviços, TCP/UDP via `windows-sys`/`iphlpapi.dll`), persistência isolada `sentinel.sqlite` (`src/store/sentinel.rs`), ponte somente leitura com `cerberus::scan`/`signature`, CLI (`cerberus sentinel snapshot|inspect|scan`), comandos Tauri e tela `#/sentinel` (`SentinelPage.tsx` com `TauriSentinelPort` e `SentinelSimulator`). Coberto por `T-SENT-01` a `T-SENT-04`.
- [x] **S2 · Postura e integridade somente leitura**: `src/sentinel/integrity.rs` distingue `Unavailable` de `Disabled`, expõe o estado do serviço `mpssvc` mantendo os perfis de firewall como `Unknown` até consulta efetiva, lista entradas de inicialização, faz diff de baseline FIM seletivo e aciona/interpreta `sfc /verifyonly` e `DISM /ScanHealth` em `pt-BR`/`en-US` (`Unknown` em saída irreconhecível) pela CLI e pelo desktop. Coberto por `T-SENT-05`. Desde 20/11/2026: antivírus pela Central de Segurança (WSC) e baseline de FIM persistida em `sentinel.sqlite` v2.
- [x] **S3 · Timeline e replay offline**: `src/sentinel/timeline.rs` processa exportações Sysmon em XML sob orçamento durante a leitura (`16 MiB` / `5.000` eventos), preserva origem e horário RFC 3339 do evento, redige argumentos sensíveis (`SEC-02`), detecta lacunas de `EventRecordID` e persiste eventos e bookmark por origem/canal em uma transação (`cerberus sentinel replay`, `T-SENT-06`). *(Faltam assinatura ao vivo de canais Event Log e suporte opcional a `.evtx` binário.)*
- [x] **S4 · Correlação e projeção Oracle**: `src/sentinel/correlation.rs` constrói `InvestigationCase` a partir da captura real salva em `sentinel.sqlite` ou de replay XML, separando identidade confirmada por SHA-256 (`Observed`) de coincidência apenas por caminho (`TemporalAssociation`), e gera `OracleCaseView` neutralizando *prompt injection* (`T-SENT-07`). Desde 20/11/2026, o caso da captura no desktop junta eventos gravados na janela e análises do histórico dos executáveis (`case_inputs`).
- [x] **S1–S4 ampliados (coletores nativos próprios, sem `osquery`)**: Registro (`Run`, `RunOnce`, `Winlogon`, `IFEO`), perfis reais de firewall (`INetFwPolicy2`), Tarefas Agendadas (`Schedule.Service`), assinaturas WMI (`root\subscription`), drivers (`SERVICE_DRIVER`), cache DNS (`dnsapi.dll`), módulos/regiões por PID (`TH32CS_SNAPMODULE` + `VirtualQueryEx` somente consulta), leitura sob demanda de `.evtx`/Event Log (`wevtapi.dll`) e explorador `#/sentinel` com abas dedicadas (`T-SENT-01..06`).
- [ ] **Fechar a matriz multi-build do `WIN-01`**: `WIN-01` está validado em caráter parcial na máquina de referência sem elevação (`T-SENT-02`, `T-SENT-04`, `T-SENT-05`, `T-SENT-06` e `desktop_smoke.cjs`); falta ensaiar em diferentes edições/builds do Windows 10/11 e revisar `SEC-02` em exportações.
- [ ] **S5 · Laboratório comportamental**: infraestrutura entregue em 20/11/2026, sem treino: `cerberus_lab.sentinel` lê cópia do `sentinel.sqlite` conferindo SHA-256, agrega janelas por host/boot e divide por host com a trava anti-vazamento (`T-SLAB-01`, `cerberus-lab sentinel-windows`); perfil leve de captura (Gaming Mode, `sentinel snapshot --profile leve`, `T-SENT-02`). Faltam telemetria real de vários dias e os baselines (Isolation Forest, LogReg, LightGBM) com `ML-01..03` próprios.
- [ ] **S6 · Extensões opcionais**: consumidor ETW (`FerrisETW`) sob orçamento após medir overhead (coleta de sistema do escopo `osquery` coberta nativamente pelos coletores Win32/COM próprios).

---

## Cerberus Studio

Dossiê de arquitetura e entrega em [docs/12-Studio/Studio.md](../12-Studio/Studio.md), [Entrega.md](../12-Studio/Entrega.md) e [Interface.md](../12-Studio/Interface.md), com proposta de persistência no [ADR-019](../08-ADRs/ADR-019-Catalogo-e-Snapshots-do-Studio.md).

- [x] **Etapa R0 · Dossiê, schema e contratos**: 15 entregáveis documentados em `docs/12-Studio/`, `studio-v1.schema.json` validado com 11 exemplos positivos e 11 controles negativos, diagramas Mermaid verificados e `ADR-019` redigido para revisão. [Entrega](../12-Studio/Entrega.md)
- [x] **Protótipo navegável (`#/studio`)**: 10 áreas implementadas no frontend (`Perfis`, `Modelos`, `Pipelines` em grafo SVG e lista, `Risco`, `Recursos`, `Benchmarks` com leitura local de G1/EXP-01/ledger, `Knowledge`, `Ferramentas`, `Relatórios` com exportação JSON/HTML/Markdown/CSV/impressão e `Aparência`), com suítes `studio.test.ts` e `studio.e2e.ts` validadas no Edge. [Interface e pendências](../12-Studio/Interface.md)
- [ ] **Revisão do `ADR-019` e Etapa Fundação (leitura Rust)**: leitura entregue em 20/11/2026: `cerberus::studio::catalog` monta documentos `studio-v1` dos modelos e do manifesto de ferramentas com SHA-256 fixado, sem Python e sem gravar (`cerberus studio catalog`, comando `studio_catalog`, `T-STU-01`); no desktop o Studio junta esses documentos ao catálogo local, validados pelo schema. Falta aprovar o `ADR-019` para a persistência (`studio.sqlite`) e os snapshots.
- [ ] **Etapa Curto prazo (catálogo e snapshots)**: persistir `studio.sqlite` separado do histórico (`DB-01`, `AR-01`), gravar snapshot imutável por análise no `ScanReport`, ativar revisão por controle otimista e validar backup/restauração.
- [ ] **Etapas Curto prazo médio/alto e Avançado**: planejador/executor real de DAG em Rust com cache e cancelamento, adaptadores externos (`TOOL-01`), avaliação de canvas (`React Flow`) vs lista no WebView2, integração real com Knowledge, telemetria de recursos e fusão (`FUS-01`).

---

## Cerberus Knowledge (`P4 · K0–K8`) e Isolamento Avançado (`P3`)

### P4 · Cerberus Knowledge — K0–K2 descongelados em 20/11/2026, sem modelos

O mantenedor descongelou só K0–K2. A frase anterior, "congelado até a F2 entregue", deixa de valer para essas fases: a F2 entregou o plano mínimo, e o `DET-03` em `BLOCKED` não bloqueia o Knowledge. K3 a K8 continuam congelados.

Os gates `KN-AC01` a `KN-AC10` seguem `NOT TESTED` no produto ([Roadmap Knowledge](../11-Knowledge/Roadmap.md), [Critérios Knowledge](../11-Knowledge/Criterios-de-Aceite.md)).

- [x] **K0 · Pesquisa e contratos**: requisitos, arquitetura de dados, segurança, `ADR-005` a `ADR-007`, critérios `KN-AC01`–`KN-AC10` e validação documental (`DOC-01`/`DOC-02` PASS). [Validação documental](../11-Knowledge/Validacao-Documental.md)
- [x] **Protótipo simulado na interface (`#/knowledge`)**: biblioteca offline pt-BR, chat com histórico local em IndexedDB, múltiplas conversas, opção de fonte ao digitar e contexto autorizado pelo Inspetor em memória durante a visita ([Plano do chat](../07-Planejamento/Plano-Chat-do-Prototipo.md)).
- [x] **K0 · Preparação do experimento**: corpus editorial (7 artigos), perfil da máquina, 40 perguntas com artigo esperado e metas de recall@1, recall@5, MRR, abstenção, p95 e tamanho registradas antes da medição. [Experimento K0](../11-Knowledge/Experimento-K0.md) · [`perguntas-k0.json`](../../knowledge/perguntas-k0.json)
- [x] **K1 · Base oficial**: 7 artigos em `knowledge/oficial/` com licença e manifesto SHA-256; coleção alterada, incompleta ou a mais é recusada (`cerberus knowledge manifest|build`, `T-KN-01`). Falta a revisão editorial do mantenedor (D7).
- [ ] **K2 · Busca offline**: índice SQLite FTS5 e decisões (recusa, abstenção, ranking) em Rust entregues (`cerberus knowledge search|ask`, `T-KN-02`); as rodadas B9 e B9 v2 (piso de 1/4 dos termos, cego novo) passaram recuperação, latência e tamanho, mas falharam a abstenção fora do escopo (0,50 contra 0,80) numa pergunta com o vocabulário do domínio, então o K2 segue aberto; desde 20/11/2026 a janela desktop usa a coleção embutida, o FTS5 em memória e as decisões do núcleo (`knowledge_list`, `knowledge_ask`, `T-GUI-03`), e o simulador fica só no navegador.
- [ ] **K3 · RAG local**: comparar recuperação textual, semântica e híbrida; geração local opcional só com ganho comprovado (`H8` / `LLM-01`).
- [ ] **K4 · Personalização**: importar Markdown/TXT, desativar, excluir e exportar coleções.
- [ ] **K5 · Atualizações**: pacotes assinados e recuperação em falha de ativação (depende de `SEC-03`).
- [ ] **K6 · Integração com o scanner**: porta de leitura autorizada por sessão e objeto ligada ao store real da F3.
- [ ] **K7 · Grafo de conhecimento** e **K8 · Ecossistema**: relações com proveniência e possível catálogo comunitário após governança de licenças e moderação.

### P3 · Isolamento avançado — ADR proposto

- [x] Avaliar a necessidade, revisar o [modelo de ameaças](../04-Seguranca/Modelo-de-Ameacas.md) e propor o [ADR-021](../08-ADRs/ADR-021-Isolamento-Avancado-em-Laboratorio.md): laboratório offline em VM, importação de relatórios num sentido só, nenhuma detonação no host. Conclusão: a v1 não precisa de P3.
- [ ] Aprovar o ADR-021 (D4) e validar a fronteira com as sondas benignas da ferramenta falsa na VM (D9), pré-requisito para `H9` e `DET-03`.

---

## Painel resumido dos gates ([Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md))

| Situação | Gates | Observação de alinhamento |
| --- | --- | --- |
| **PASS** | `AR-01`, `AR-02` (sem fila), `AR-04`, `DET-01`, `SEC-01`, `DOC-01`, `DOC-02`, `SK-01`, `TOOL-01`, `ML-01`, `ML-02`, `ML-03` | `AR-04` aprovado na F3 e S3/S4 (`T-HIST-03`, `T-CLI-05`, `T-SENT-06`, `EXP-02` e `desktop_smoke.cjs`). `ML-02` usa o braço sem ML como "nenhuma detecção" nos vetores (`EXP-13`); `TOOL-01` vale para DiE 4.0.0 (AppContainer comum) e ferramenta falsa (`EXP-08`). |
| **PASS provisório / parcial** | `DET-02`, `DB-01`, `DB-02`, `COV-01`, `SEC-02`, `PERF-01`, `WIN-01`, `GAME-01` (parcial por estrato) | `GAME-01` passa em `Mods .NET` e `Windows`, falha na soma de mods e segue insuficiente em jogos nativos (`EXP-09` rodada 2). `DB-01` passou na F3 e no Sentinel (`T-HIST-01..03`, `T-SENT-03`); falta futuro catálogo Studio. `WIN-01` passa no build `26200.9974` sem elevação (`T-SENT-02`, `05`, `06` e `desktop_smoke.cjs`), pendente outras edições/builds. |
| **BLOCKED / NOT TESTED** | `DET-03`, `FUS-01`, `EMU-01`, `LLM-01`, `SEC-03`, `REL-01`, `SK-02`, `KN-AC01`–`10` | Dependem de corpus malicioso autorizado (`DET-03`), segundo detector calibrado (`FUS-01`), Speakeasy 2.x estabilizado e download autorizado (`EMU-01`), descongelamento do K3 (`LLM-01`), busca real do K2 (`KN-AC*`), canal de atualização (`SEC-03`) ou pacote candidato em Windows limpo (`REL-01`). |
