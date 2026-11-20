---
id: PLANO-F4
title: Plano da F4, desktop
status: planejado
owner: arquitetura
updated: 2026-11-20
---

# Plano da F4, desktop

[Roadmap](Roadmap.md) · [ADR-010](../08-ADRs/ADR-010-Prototipo-Web.md) · [ADR-002](../08-ADRs/ADR-002-Nucleo-e-fronteiras.md) · [ADR-009](../08-ADRs/ADR-009-Contencao-do-Worker.md) · [ADR-011](../08-ADRs/ADR-011-Historico-em-SQLite.md) · [Validação do protótipo](../06-Qualidade/Validacao-do-Prototipo-Desktop.md)

## Objetivo e escopo

Levar o protótipo web (`frontend/`, ADR-010) a um aplicativo desktop do Windows que analisa arquivos de verdade com o núcleo Rust. A interface lê o mesmo `ScanReport` da CLI (paridade CLI/GUI) e o histórico SQLite da F3. A política continua só em Rust: a interface apresenta, nunca decide (ADR-001, ADR-004).

**Fora do escopo.** Instalador, assinatura paga, atualização automática (F5), Knowledge real (P4) e quarentena real.

**Classe de risco.** R4 na fronteira entre a interface e o núcleo (IPC, permissões); R1 no restante da interface.

## O shell (decidido: Tauri 2, [ADR-014](../08-ADRs/ADR-014-Shell-Desktop-Tauri.md))

| Opção | Como | A favor | Contra |
| --- | --- | --- | --- |
| **A. Tauri 2 (recomendada)** | O React do protótipo roda no WebView2; o núcleo é chamado em Rust por comandos Tauri, no mesmo processo que hoje é a CLI | Reaproveita todo o `frontend/`; um só executável; o núcleo e o worker continuam iguais; o WebView2 já vem no Windows 11 | Árvore grande de dependências; exige ACL de comandos e CSP; o WebView2 é mais uma superfície |
| B. `wry` direto | Só a janela WebView2, sem o framework | Menos dependências | IPC, menu e ciclo de vida feitos à mão |
| C. Interface nativa (`egui`) | Reescrever as telas em Rust | Sem web, binário menor | Joga fora o protótipo validado; acessibilidade mais fraca |
| D. Servidor local + navegador | A CLI serve a interface em `127.0.0.1` | Simples | Porta local aberta, e o navegador do usuário vira parte da fronteira |

A distribuição "só binário, sem instalador" (Roadmap F5) funciona com a opção A gerando o executável sem pacote (`tauri build --no-bundle`), desde que o WebView2 esteja presente.

## Fatias

| Fatia | Entregável | Testes | Critérios |
| --- | --- | --- | --- |
| **F4.1 Paridade de contrato** (feita) | O adaptador do frontend aceita o contrato 0.7.0 (formatos `seven_zip` e `rar`), e a fixture é um relatório real da CLI atual | `contract.test.ts` com a fixture nova | AR-01, DET-01 |
| **F4.2 Shell** (feita) | Tauri 2 em `frontend/src-tauri/`, fora do workspace da raiz (como `fuzz/`), com `TauriScanPort` real chamando `scan_paths_with` e o worker contido no próprio executável | `T-GUI-01` (motores iguais aos da CLI) e `tauri-scan.test.ts` (relatório entregue sem alteração) | AR-01, SEC-01 |
| **F4.3 Histórico** (feita) | Toda análise da janela vai para `%LOCALAPPDATA%\Cerberus\historico.sqlite`; o painel e a lista mostram as análises antigas, e o relatório reabre do banco depois de fechar o app. Desde 20/11/2026, o painel Dados locais em Configurações procura um SHA-256 (`history_find_hash`) e apaga o histórico inteiro com confirmação (`history_clear`, `T-HIST-05`) | `T-GUI-01/historico-local` e `tauri-scan.test.ts` (reabre do histórico); verificado no app real, fechando e reabrindo | DB-01, AR-01 |
| **F4.4 Fronteira** (feita; estendida para grafo e Sentinel) | Os comandos do app declarados no `build.rs` viram permissões (13 comandos: `scan_files`, `history_list`, `history_show`, `history_graph` e os nove comandos do Sentinel); a janela só tem `core:default`, `dialog:allow-open` e essas permissões; CSP só local | `tools/desktop_smoke.cjs` no executável de release (`cerberus-desktop.exe`): análise de pasta, reconstrução do grafo por cursor (`history_graph`), captura e reabertura de caso Sentinel, `WIN-01` (`sentinel_integrity`, `sentinel_verify` com `sfc`/`dism` sem elevação e recusa de `ProcessKey` encerrada), comandos fora da ACL recusados, `fetch` externo bloqueado e tráfego só `ipc.localhost`/`tauri.localhost` | SEC-02, SEC-01, AR-04, WIN-01 |
| **F4.5 Empacotamento** (pronto, release real pendente) | `tools/package_release.ps1` monta CLI, app, regras, avisos de terceiros, três SBOMs CycloneDX (UnRAR como `LicenseRef-UnRAR`) e `SHA256SUMS`; `.github/workflows/release.yml` faz o mesmo com atestação de proveniência e, com tag `v*`, cria a release como rascunho para o mantenedor publicar | Pacote montado e somas conferidas na máquina de referência. No GitHub Actions (execução manual), compilação, SBOMs e somas passaram; a atestação só funciona com o repositório público e fica pulada enquanto ele for privado. Teste em Windows limpo e primeira tag NOT TESTED | REL-01 |

## Riscos e interrupção

- **Árvore de dependências do Tauri.** Revisão de licenças e do `cargo tree` na F4.2; o shell fica fora do workspace para não pesar no CI do núcleo.
- **Divergência entre CLI e GUI.** A GUI só chama as mesmas funções da biblioteca, sem montar relatório próprio; o teste de paridade bloqueia a fatia.
- **Interromper se** o shell exigir mudar o worker ou o contrato, ou se o WebView2 não puder ficar sem rede (CSP), até decidir de novo.
