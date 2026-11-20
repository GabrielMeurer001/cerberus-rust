---
id: ADR-014
title: Shell desktop com Tauri 2
status: provisorio
owner: arquitetura
updated: 2026-11-18
---

# Shell desktop com Tauri 2

[Registro](Registro.md) · [Plano da F4](../07-Planejamento/Plano-F4.md) · [ADR-010](ADR-010-Prototipo-Web.md) · [ADR-009](ADR-009-Contencao-do-Worker.md) · [ADR-002](ADR-002-Nucleo-e-fronteiras.md)

**Contexto.** A F4 leva o protótipo web (ADR-010) a um aplicativo do Windows que analisa arquivos de verdade. O [plano](../07-Planejamento/Plano-F4.md) comparou Tauri 2, `wry`, `egui` e servidor local. O mantenedor escolheu Tauri 2.

**Decisão provisória.**

- **Onde.** O shell fica em `frontend/src-tauri/` (layout padrão da CLI do Tauri), com `[workspace]` próprio e lockfile próprio, iniciado do lockfile da raiz para herdar o `rsa` fixado. O CI do núcleo não compila o shell. A interface é o mesmo React de `frontend/`, servido de `frontend/dist` dentro do WebView2.
- **Um executável, dois papéis.** `cerberus-desktop.exe` é a janela e também o worker contido. Com o argumento `worker` ele chama `cerberus::worker::serve()`, o mesmo do `cerberus worker`, então o AppContainer em LPAC, o Job Object e a validação da resposta (ADR-009 e ADR-013) valem iguais.
- **Comando de varredura.** `scan_files(paths, scan_id, profile)` chama `scan_paths_with_tools` da biblioteca com o mesmo `scan::tool_set_for` da CLI e os modelos instalados por `cerberus models install` (`T-GUI-02`); sem perfil, usa `rapido`. Roda com o worker contido, o pacote `cerberus-base.yar` embutido e uma lista de hashes vazia. A configuração é a mesma de `cerberus scan --rules rules/cerberus-base.yar --hashes <lista vazia>` (`T-GUI-01`). A análise roda fora da thread da interface (`spawn_blocking`). A GUI não monta relatório próprio: recebe o `ScanReport`, valida pelo `adaptReport` e deriva o grafo só do que ele traz.
- **Seleção.** Só pelo diálogo de abrir do sistema (`tauri-plugin-dialog`). A interface não tem campo para digitar caminho.
- **Fronteira da janela.**
  - Capacidades: `core:default` e `dialog:allow-open`; sem salvar, sem shell, sem sistema de arquivos e sem rede.
  - CSP: só recursos locais, mais o canal de IPC (`connect-src ipc: http://ipc.localhost`).
  - O executável sai sem pacote (`tauri build --no-bundle`), coerente com "só binário, sem instalador".
- **No navegador nada muda.** Sem o Tauri (`isDesktop()` falso), a interface continua usando o simulador do protótipo, e os testes de ponta a ponta continuam valendo.

**Alternativas.** As do plano da F4: `wry` direto (IPC e ciclo de vida feitos à mão), `egui` (reescreve as telas) e servidor local (porta aberta e o navegador do usuário dentro da fronteira).

**Riscos aceitos.**
- **Árvore de dependências grande.** O SBOM do shell lista 426 componentes (`tools/package_release.ps1`); a revisão de licenças deles fica para a F5.
- **WebView2 é superfície extra.** Mitigada pela CSP e pelas capacidades mínimas. Desde a F4.4, os comandos do app (`scan_files`, `history_list`, `history_show`) são declarados no `build.rs`, viram permissões, e a janela só chama o que a capacidade libera.
- **Cancelamento e uma análise por vez (`AR-02`, 20/11/2026).** A janela aceita uma análise por vez (a segunda é recusada) e o comando `scan_cancel` para a análise antes do próximo arquivo ou ferramenta; a cancelada não grava no histórico (`T-WRK-04`, `T-GUI-02`). Não há fila.
- **Histórico ligado por padrão no desktop (F4.3).**
  - Cada análise da janela vai para `%LOCALAPPDATA%\Cerberus\historico.sqlite` pelo mesmo `record_scan` da CLI, e a lista conta achados e leituras completas em Rust.
  - O banco guarda caminhos de arquivo. Ele fica só neste computador e nunca é transmitido. Na CLI o histórico continua opcional (`--history`).
  - O ADR-011 pedia revisão de `SEC-02` antes de o histórico virar padrão. A revisão foi feita em 20/11/2026: a redação da exportação e os dados sentinela passam (`T-PRIV-01`, `T-HIST-05`), o processo do Cerberus só usa loopback e apagar tira os dados do disco. Por decisão do mantenedor, o histórico continua ligado por padrão na janela e declarado nas [notas da release](../../NOTAS-DE-RELEASE.md); na CLI segue opcional.
  - Desde 20/11/2026, Configurações › Dados locais apaga o histórico inteiro com confirmação (`history_clear`: filhos antes dos pais, `secure_delete` e `VACUUM`, `T-HIST-05`).
- **Rede do runtime WebView2 (achado de 20/11/2026, risco aceito e declarado).**
  - **O que foi visto:** o smoke amostrou as conexões da árvore de processos do app. O próprio Cerberus fica só no loopback, mas o `msedgewebview2.exe` abre uma conexão TLS com a Microsoft (`52.97.26.x:443`) cerca de 2,5 s depois de abrir. Isso acontece sem ação do usuário e antes de qualquer análise.
  - **O que foi tentado:** argumentos de linha de comando para desligar a rede de fundo não impediram a conexão. A CSP e o rastreio da página não a veem, porque ela é do runtime, não do conteúdo.
  - **O que se sabe do conteúdo:** nenhum dado de análise existe nesse momento; o que o runtime envia não foi inspecionado (TLS).
  - **Decisão do mantenedor (20/11/2026):** declarar nas [notas da release](../../NOTAS-DE-RELEASE.md), que dizem também que a linha de comando não usa o WebView2. O smoke continua relatando a conexão a cada rodada, como informação, para que uma mudança de comportamento apareça; a verificação do processo do Cerberus segue obrigatória.
  - **Ficaram de fora:** investigar as políticas do WebView2, o que exigiria mexer em configuração do sistema, e reabrir a escolha do shell.
- **WebView2 em Windows 10 antigo.** O executável sem instalador não instala o WebView2, que já vem no Windows 11.

**Verificação.**
- `T-GUI-01`: os motores da GUI são iguais aos da CLI (mesmo identificador de regras e mesma lista) e seleção vazia é recusada.
- `tauri-scan.test.ts`: o grafo sai só do relatório; a porta entrega o relatório sem alterar, a sequência de pacotes nunca inverte e o cancelamento falha com mensagem clara.
- `tools/desktop_smoke.cjs` (20 verificações e um relato informativo da rede do runtime WebView2, em 20/11/2026), no executável de release com depuração do WebView2 só no loopback, `LOCALAPPDATA` numa pasta temporária (o histórico real nunca é lido nem apagado) e o diálogo nativo trocado pela pasta de teste:
  - a análise de pasta termina e o relatório abre;
  - o seletor de perfil aparece, `scan_options` lista os quatro perfis, a busca por hash acha a análise, a exportação sai sem o nome do usuário e apagar o histórico esvazia a lista;
  - a Biblioteca responde pela busca real (comando e chat digitado na tela) e o catálogo do Studio chega do núcleo;
  - o caso do Sentinel reabre pela captura salva e a postura, `sfc`/`DISM` sem elevação e o processo encerrado se comportam como o `WIN-01` pede;
  - comandos fora da ACL (`dialog|save`, `dialog|message`, `fs|read_file`) são recusados;
  - `fetch` externo é bloqueado pela CSP;
  - todo o tráfego da página fica em `ipc.localhost`.

**Reavaliação.** Ao acrescentar comandos (cada um precisa entrar no manifesto e na capacidade) ou se o tamanho e o tempo de compilação do shell pesarem na F5.
