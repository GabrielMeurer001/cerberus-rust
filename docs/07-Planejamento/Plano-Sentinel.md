---
id: PLANO-SENTINEL
title: Plano do Cerberus Sentinel (Network & Integrity)
status: planejado
owner: engenharia
updated: 2026-11-20
---

# Plano do Cerberus Sentinel (Network & Integrity)

[Portal](../00-Inicio/Home.md) · [Roadmap](Roadmap.md) · [ADR-020](../08-ADRs/ADR-020-Sentinel-Telemetria-e-Fronteiras.md) · [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md) · [Arquitetura híbrida](../03-Arquitetura/Arquitetura-Hibrida.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

**Objetivo.** Concretizar a trilha **P2 (Health e sensores)** do [Roadmap](Roadmap.md) a partir da proposta *Sentinel: Network & Integrity* (Vol. 05, 19/11/2026), em fatias incrementais (**S0 a S6**, equivalentes às fases `P0 a P6` do PDF) que rodam **em paralelo** às frentes F2–F5, P1 (ML estático) e P5 (H1–H9) sem alterar o `ScanReport` `0.9.0`, o `historico.sqlite` nem os treinos EMBER2024 do laboratório.

## Fatias e equivalência com o Volume 05

| Fatia | Fase no PDF | Classe de risco | Entrega verificável | Dependência nova | Gate | Reversão |
| --- | --- | --- | --- | --- | --- | --- |
| **S0** | `P0 · auditoria` | R0 | Auditoria de reúso e licenças, [ADR-020](../08-ADRs/ADR-020-Sentinel-Telemetria-e-Fronteiras.md), este plano e integração no portal e no roadmap. | nenhuma | `DOC-01`, `DOC-02` | reverter commit documental |
| **S1** | `P1 · snapshots` | R1 / R4 | Contratos `src/domain/sentinel.rs`; coletores Win32 (`Toolhelp32`, `QueryFullProcessImageNameW`, `GetProcessTimes`, `EnumServicesStatusExW`, `GetExtendedTcpTable`, `GetExtendedUdpTable`); persistência `src/store/sentinel.rs` (`sentinel.sqlite`); ponte somente leitura com `cerberus::signature` e `cerberus::scan`; CLI `cerberus sentinel` e tela `#/sentinel`. | features oficiais do `windows-sys 0.61.2` já instalado | `WIN-01`, `AR-01`, `DB-01`, `DET-01`, `SEC-01`, `SEC-02` | remover subcomando/rota; scanner e histórico permanecem intactos |
| **S2** | `P2 · integridade` | R1 / R4 | `src/sentinel/integrity.rs`: postura de proteção/firewall (distinguindo indisponível de desativado), inventário somente leitura de inicialização, baseline seletivo de hashes (FIM) e verificação sob demanda `sfc /verifyonly` e `DISM /ScanHealth` com parser multi-idioma (`pt-BR` e `en-US`) e estado `unknown` explícito. | nenhuma | `WIN-01`, `DET-01`, `SEC-01` | desativar módulo de integridade; nenhuma mutação no SO é feita |
| **S3** | `P3 · timeline` | R3 / R4 | `src/sentinel/timeline.rs`: `EventEnvelope`, replay offline de eventos Sysmon em XML sob orçamento, bookmark persistente por origem/canal em transação com detecção de lacunas de `EventRecordID` e redação de argumentos sensíveis. | `quick-xml` e `time` no replay XML; crate `evtx` opcional para binário `.evtx` | `AR-02`, `AR-04`, `DB-01`, `DB-02`, `SEC-01`, `SEC-02`, `WIN-01` | operar apenas por snapshots da S1 |
| **S4** | `P4 · correlação` | R2 / R4 | `src/sentinel/correlation.rs`: grafo de investigação (`Process`, `Executable`, `File`, `NetworkConnection`, `Domain`, `RegistryKey`, `ScanFinding`), distinção entre causalidade observada e associação temporal, montagem de `InvestigationCase` e projeção `OracleCaseView` somente leitura com sanitização contra *prompt injection*. | nenhuma | `AR-04`, `DET-01`, `LLM-01` | manter snapshots e timeline sem síntese de caso |
| **S5** | `P5 · laboratório` | R2 | `lab/sentinel/` (isolado do treino estático): baselines Isolation Forest / Logistic Regression / LightGBM sobre agregados temporais de eventos, avaliação por host/sessão e perfil `Gaming Mode` medido no [Gaming Benchmark](../09-Experimentos/Gaming-Benchmark.md). | scripts isolados em `lab/sentinel/` | `ML-01` a `ML-03`, `GAME-01`, `PERF-01` | manter modelos em shadow ou descarregados |
| **S6** | `P6 · extensões` | R4 | Consumidor ETW opcional para contadores de bytes por processo validados, adiado até a B7 e o D12; o `osquery` foi avaliado e não entra (ver avaliação abaixo). | `ferrisetw` opcional após medir overhead | `PERF-01`, `WIN-01`, `SEC-01` | retornar aos coletores nativos da S1/S3 |

## Arquitetura e fronteiras de paralelismo

```mermaid
flowchart TD
    SNAP["Snapshots Win32 (S1)<br/>Toolhelp32 + GetProcessTimes + IpHelper"] --> NORM["Domínio puro em Rust<br/>ProcessKey · árvore pai/filho · redação SEC-02"]
    INT["Integridade e postura (S2)<br/>Firewall/WSC · Startup · FIM · SFC/DISM verifyonly"] --> NORM
    EVT["Timeline e replay (S3)<br/>Sysmon / Event Log / Replay offline + Bookmark"] --> NORM
    NORM --> STORE["Persistência isolada (sentinel.sqlite)<br/>Tabelas STRICT · SHA-256 canônico · Retenção em Rust (DB-01)"]
    NORM --> CORR["Correlação e casos (S4)<br/>Grafo observado vs temporal · InvestigationCase"]
    NORM -->|Caminho do executável sob demanda| SCAN["Binary Inspector existente<br/>cerberus::signature + cerberus::scan (LPAC)"]
    SCAN -->|ScanReport 0.9.0 + scan_id| CORR
    STORE --> UI["CLI cerberus sentinel + Tauri/React #/sentinel<br/>Projeções paginadas e Oracle somente leitura"]
    CORR --> UI
```

## Inventário de licenças e restrições operacionais

- **Sysinternals (`Sysmon`, `Process Explorer`, `TCPView`, `Autoruns`, `Sigcheck`)**: os termos da Microsoft proíbem redistribuição. O Cerberus nunca empacota binários do Sysinternals; detecta se o Sysmon já está presente no sistema, lê eventos pelos canais oficiais ou por arquivos de replay e apresenta instruções oficiais quando ausente.
- **System Informer (`MIT`)**: referência de engenharia e UX para comparação de snapshots; nenhum driver (`ksi.sys`) nem código C é incorporado.
- **Regras de correlação**: regras próprias do Cerberus em Rust seguem `MIT OR Apache-2.0`. Regras externas SigmaHQ usam *Detection Rule License (DRL 1.1)* e só podem entrar em pacote externo separado com atribuição explícita.
- **Privacidade e menor privilégio (`SEC-02`, `WIN-01`)**: sem captura de teclado, payloads de rede, proxy TLS ou dumps de memória. Argumentos sensíveis em linhas de comando (`--token`, `--password`, `--api-key`, `Bearer`) são redigidos antes de persistir ou exibir.

## Avaliação documental da S6: FerrisETW e osquery (20/11/2026)

Só metadados e documentação foram consultados: a API do crates.io, a API do GitHub, a documentação da Microsoft para `StartTraceW` e o arquivo `LICENSE` do osquery. Nada foi baixado, instalado nem medido. Custos de CPU e RAM continuam **não medidos** até a rodada B7 do plano consolidado.

| Critério | FerrisETW | osquery |
| --- | --- | --- |
| Versão | crate `ferrisetw` 1.2.0, de 27/06/2024. Nenhuma versão publicada depois disso, mas há commits no repositório entre 18 e 20/11/2026 (licença, documentação e parser de GUID). | 5.24.1, de 29/10/2026. Antes: 5.24.0 (09/10/2026) e 5.23.1 (24/06/2026). |
| Licença | `MIT OR Apache-2.0`, compatível com o projeto. | `Apache-2.0 OR GPL-2.0-only`, à escolha de quem usa. |
| Manutenção | O README ainda diz "WIP". Depende de `windows` 0.57, enquanto o Cerberus usa `windows-sys` 0.61.2: seria uma segunda pilha de bindings no build. | Releases regulares. Projeto da Linux Foundation, com C++ e SQLite próprios. |
| Distribuição | Crate compilada no binário, opcional por feature. | MSI de 20,8 MB ou zip x64 de 19,8 MB (tamanhos compactados), instalado pelo usuário. O Cerberus não o empacotaria. |
| Privilégio | Controlar uma sessão de rastreamento exige administrador, o grupo *Performance Log Users* ou serviço como LocalSystem, LocalService ou NetworkService. Sem isso, `StartTraceW` devolve `ERROR_ACCESS_DENIED`. O desktop roda como usuário comum, então a S6 exigiria elevação ou mudança de grupo autorizada pelo usuário. | O MSI instala o serviço `osqueryd`. Quais tabelas do Windows funcionam sem elevação: **não verificado**. |
| Ganho para o Sentinel | Bytes por processo (provedor candidato `Microsoft-Windows-Kernel-Network`; eventos e campos **não verificados** nesta consulta), que hoje nenhum coletor da S1 fornece. | Processos, serviços, portas e chaves de inicialização. A S1 e a S2 já coletam isso com `windows-sys`. |
| Custo e risco | Sessão ETW por coleta, com buffers do kernel e perda de eventos sob carga. A perda precisa virar lacuna tipada (`WIN-01`). | Um segundo agente residente com superfície própria e consultas SQL. Sobrepõe a S1 e a S2 e acrescenta um processo privilegiado fora do controle do Cerberus. |

**Recomendação.**
- **osquery: não adotar na S6.** O ganho sobrepõe coletores já entregues, e o custo inclui um serviço extra e privilégio que o MVP evita ([ADR-020](../08-ADRs/ADR-020-Sentinel-Telemetria-e-Fronteiras.md)). Reavaliar só se surgir uma tabela sem equivalente nativo e com necessidade demonstrada.
- **ETW: adiar até a B7 e o D12.** Só vale abrir sessão ETW se a B7 mostrar que bytes por processo mudam uma decisão de investigação. Nesse caso, comparar duas opções: o FerrisETW, se houver release posterior à 1.2.0, ou um consumidor mínimo sobre `OpenTraceW` e `ProcessTrace` do `windows-sys` já presente, sem segunda pilha de bindings. Em qualquer opção, a sessão roda só com elevação explícita, é opcional e desligada por padrão, e a perda de eventos aparece como lacuna.

## Matriz de testes (`T-SENT-01` a `T-SENT-07`)

Os testes são registrados no [catálogo de testes](../06-Qualidade/Catalogo-de-Testes.md):
- `T-SENT-01` (N0, `AR-01`, `SEC-02`): round-trip de `EndpointSnapshot`, `ProcessKey`, `NetworkFlow`, `EventEnvelope` e `InvestigationCase`; árvore pai/filho rejeita falso pai com `created_at` posterior ao filho (PID reutilizado); redação de linha de comando mascara segredos.
- `T-SENT-02` (N1/N4, `WIN-01`, `DET-01`, `SEC-01`): coleta real Win32 de processos, serviços e tabelas TCP/UDP encontra o próprio processo e socket local de teste; estados `AccessDenied`, `ProtectedProcess` e `ExitedDuringCollection` viram lacunas tipadas sem pânico.
- `T-SENT-03` (N1/N2, `DB-01`, `DB-02`, `AR-04`): paridade memória × SQLite (`sentinel.sqlite`), inspeção de `sqlite_schema` sem regras no SQL, recusa de mistura com `historico.sqlite` e `ledger.sqlite`, retenção em Rust e falha limpa sob `max_page_count`.
- `T-SENT-04` (N3, `AR-01`, `DET-01`, `SEC-01`): ponte `Sentinel → Binary Inspector` inspeciona o executável do processo de teste, calcula SHA-256, verifica Authenticode, detecta modificação em disco após início do processo e produz `ScanReport` `0.9.0` válido.
- `T-SENT-05` (N1/N2, `WIN-01`, `DET-01`): parser de `sfc /verifyonly` e `DISM /ScanHealth` em `pt-BR` e `en-US` (íntegro, violação, elevação necessária e saída irreconhecível → `Unknown`, nunca sucesso falso) e diff de baseline FIM seletivo.
- `T-SENT-06` (N2/N3, `AR-04`, `SEC-01`, `WIN-01`): replay offline de eventos Sysmon, detecção de lacuna em `EventRecordID`, retomada por bookmark sem duplicata e resistência a entradas malformadas/truncadas.
- `T-SENT-07` (N2, `AR-04`, `LLM-01`): grafo de investigação separa causalidade comprovada de associação temporal; projeção `OracleCaseView` neutraliza tentativas de *prompt injection* embutidas em linhas de comando, caminhos e domínios DNS.

**Andamento (2026-11-20).** Fatias **S0 a S4** implementadas e ampliadas em **Rust nativo sem dependências externas** (`src/domain/sentinel.rs`, `src/sentinel/`, `src/store/sentinel.rs`), na CLI (`cerberus sentinel`), nos comandos Tauri (`sentinel_snapshot`, `sentinel_case`, `sentinel_list`, `sentinel_replay`, `sentinel_verify`, `sentinel_baseline`, `sentinel_inspect_pid`, `sentinel_scan_pid`, `sentinel_integrity`, `sentinel_eventlog`) e no explorador `#/sentinel` (`SentinelPage.tsx`, `SentinelExplorerViews.tsx`), com os sete testes `T-SENT-01` a `T-SENT-07` passando. A coleta nativa agora inclui persistência no Registro (`Run`, `RunOnce`, `Winlogon`, `IFEO`), perfis reais de firewall (`INetFwPolicy2`), Tarefas Agendadas (`Schedule.Service`), assinaturas WMI (`root\subscription`), drivers via SCM (`SERVICE_DRIVER`), cache DNS (`dnsapi.dll`), módulos/DLLs e contagem de regiões executáveis (`TH32CS_SNAPMODULE` + `VirtualQueryEx` sem dump) no inspetor de PID e leitura sob demanda de `.evtx` e canais Event Log via `wevtapi.dll`. Desde 20/11/2026 (A16–A18 do plano consolidado): o antivírus vem da Central de Segurança (WSC), qualquer fornecedor (`T-SENT-05`); o caso de uma captura salva junta os eventos gravados na janela de 24 h antes a 1 h depois e as análises do histórico dos executáveis da captura, lidas em conexão própria (`case_inputs`, `T-SENT-07`); e a baseline de FIM persiste em `sentinel.sqlite` v2 (`T-SENT-03`), com backup pela rotina comum. A infraestrutura da `S5` existe sem treino (`lab/src/cerberus_lab/sentinel.py`, `T-SLAB-01`), conferida também contra um `sentinel.sqlite` v2 real gravado por `cerberus sentinel replay`. O Gaming Mode é o perfil leve de captura (`--profile leve`): na máquina de referência, em build de depuração, o snapshot cai de cerca de 3,6 s para 93 ms (3 rodadas), porque drivers e cache DNS respondem por quase todo o custo; a medição completa (B7) segue pendente. Faltam: executar a matriz multi-build do `WIN-01` em diferentes edições do Windows 10/11, avaliar assinatura assíncrona contínua do Event Log e iniciar `S5` (`lab/sentinel/`) e eventual `FerrisETW` da `S6` (dispensando dependência externa do `osquery`). Acompanhe em [Acompanhamento](../10-Acompanhamento/README.md).
