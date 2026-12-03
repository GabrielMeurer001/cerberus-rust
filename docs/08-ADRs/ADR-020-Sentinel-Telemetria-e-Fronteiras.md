---
id: ADR-020
title: Telemetria local, identidade de processos e fronteiras do Sentinel
status: provisorio
owner: arquitetura
updated: 2026-11-20
---

# Telemetria local, identidade de processos e fronteiras do Sentinel

[Registro](Registro.md) · [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md) · [ADR-002](ADR-002-Nucleo-e-fronteiras.md) · [ADR-011](ADR-011-Historico-em-SQLite.md) · [ADR-017](ADR-017-Risco-Confianca-Cobertura.md) · [Plano do Sentinel](../07-Planejamento/Plano-Sentinel.md)

**Contexto.** A trilha P2 ([Roadmap](../07-Planejamento/Roadmap.md)) e a proposta *Sentinel: Network & Integrity* (Vol. 05) ampliam o Cerberus da análise estática de arquivos para a observação sob demanda de processos, conexões TCP/UDP, postura e integridade do Windows e correlação de eventos locais. Sem fronteiras explícitas, a coleta de endpoint pode confundir PIDs reutilizados, tratar ausência de sensor ou erro de permissão como sistema limpo, misturar telemetria com o banco de histórico de análises (`historico.sqlite`) ou interferir no pipeline estático e nos treinos de ML.

**Decisão provisória.**

- **Três eixos independentes.** Saúde e postura do sistema (`Integrity`), comportamento/comunicação observados no endpoint (`Sentinel`, `Network` e `Timeline`) e avaliação estática de arquivo (`ScanReport` do Binary Inspector) têm contratos, cobertura e estados independentes ([ADR-017](ADR-017-Risco-Confianca-Cobertura.md)). Anomalia de rede ou componente ausente nunca equivale à confirmação de malware.
- **MVP somente leitura e sob controle do usuário.** Sem driver próprio, sem proxy TLS ou certificado de interceptação, sem bloqueio ou encerramento automático de processos e sem reparação automática do sistema (`sfc /verifyonly` e `DISM /Online /Cleanup-Image /ScanHealth` apenas sob solicitação; `/scannow` e `/RestoreHealth` ficam fora).
- **Identidade canônica por instância (`ProcessKey`).** Todo processo é identificado por `(host_id, boot_id, pid, created_at_unix_ms, process_guid opcional)`. A árvore pai/filho só vincula um pai quando `parent.created_at_unix_ms <= child.created_at_unix_ms`, impedindo falsas relações por reúso de PID no Windows.
- **Ponte somente leitura com o Binary Inspector.** Inspecionar o executável de um processo abre o arquivo em disco apenas para leitura, verifica `WinVerifyTrust` ([ADR-012](ADR-012-Assinatura-Authenticode.md)) sob demanda e, quando solicitado, encaminha o caminho ao pipeline `cerberus::scan` existente sem executar o binário. Quando o arquivo em disco foi modificado após `created_at_unix_ms`, o `ArtifactRef` marca `disk_modified_after_start = true`.
- **Cobertura explícita de sensores e permissões (`WIN-01`).** Falhas de acesso (`ERROR_ACCESS_DENIED`), processos protegidos (PPL/antimalware/anticheat), processos encerrados durante a coleta e sensores ausentes (como Sysmon não instalado) geram estados tipados (`access_denied`, `protected_process`, `exited_during_collection`, `sensor_unavailable`) e lacunas visíveis, nunca tentativa de contornar proteção nem conclusão de limpeza.
- **Persistência isolada e estrita (`DB-01`).** O Sentinel usa um banco SQLite dedicado (`sentinel.sqlite`), aberto pela mesma rotina versionada do histórico, com marcador próprio (`sentinel_snapshots`); o esquema v2 (20/11/2026) acrescenta `sentinel_baseline` para a baseline de FIM e o v3 acrescenta `sentinel_integrity` com a postura de cada captura (a janela reabre a última captura inteira e mantém um histórico que o usuário apaga por captura ou de uma vez, com `secure_delete` + `VACUUM`), migrando bancos anteriores sem perda, para impedir mistura com `historico.sqlite` e `ledger.sqlite`. O esquema contém apenas tabelas `STRICT`, chaves e índices estruturais; retenção, deduplicação, correlação e redação de argumentos sensíveis (`SEC-02`) rodam em Rust ([ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md)). O caso de uma captura lê o histórico de análises só para leitura, em conexão própria, sem gravar nada nele.
- **Coletores nativos próprios sob carga dinâmica (`ADR-009`).** Registro (`Run`/`RunOnce`/`Winlogon`/`IFEO`), drivers (`SERVICE_DRIVER`), cache DNS (`dnsapi.dll`), módulos/regiões (`TH32CS_SNAPMODULE` + `VirtualQueryEx` somente consulta com `PROCESS_QUERY_INFORMATION`, sem leitura ou dump de memória), Event Log/``.evtx`` (`wevtapi.dll`) e COM somente leitura (`INetFwPolicy2`, `ITaskService`, `IWbemLocator`) carregam DLLs do sistema dinamicamente com `LOAD_LIBRARY_SEARCH_SYSTEM32` em `src/sentinel/win_dyn.rs`, mantendo inalterada a tabela estática de imports PE do `cerberus worker` em LPAC e dispensando ferramentas externas como `osquery`.

**Alternativas.**
- *Vincular eventos e conexões apenas pelo PID*: simples, mas incorreto no Windows porque PIDs são reciclados rapidamente.
- *Adicionar `sysinfo` ou `windows` na primeira fatia*: duplica wrappers sobre APIs que o `windows-sys 0.61.2` já instalado no repositório expõe diretamente com controle exato sobre `PROCESS_QUERY_LIMITED_INFORMATION` e códigos Win32.
- *Empacotar Sysmon ou utilitários Sysinternals*: proibido pelos termos de licenciamento da Microsoft; o Cerberus apenas consome o canal oficial do Event Log quando já instalado ou arquivos exportados para replay offline.

**Verificação.** `T-SENT-01` a `T-SENT-07` cobrindo `AR-01`, `AR-04`, `DB-01`, `DB-02`, `DET-01`, `WIN-01`, `SEC-01`, `SEC-02` e `LLM-01`.

**Reavaliação.** Ao introduzir coleta contínua por assinatura do Event Log (S3), modelos de anomalia sobre janelas de eventos (S5) ou consumidor ETW opcional (S6).

**Avaliação da S6 (20/11/2026, só documental).** O osquery não entra: sobrepõe a S1 e a S2 e traz um serviço residente extra. O consumidor ETW fica adiado até a medição B7 e o D12. Controlar uma sessão ETW exige administrador, o grupo *Performance Log Users* ou uma conta de serviço, o que contraria o MVP somente leitura sob usuário comum. Se o ETW entrar, será opcional, desligado por padrão e com elevação explícita, e a perda de eventos vira lacuna tipada. Comparação, licenças e fontes no [Plano do Sentinel](../07-Planejamento/Plano-Sentinel.md).
