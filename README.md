# Cerberus

Analisador estático local sob demanda em **Rust** para arquivos, mods e instaladores no Windows — com contenção nativa em `AppContainer LPAC`, classificadores `LightGBM` calibrados, explorador local **Sentinel** (100% nativo em Win32/COM, sem agentes externos) e interface desktop **lo-fi 16-bit** em Tauri 2 + React.

> **Links essenciais:** [Portal de engenharia (Obsidian)](docs/00-Inicio/Home.md) · [Acompanhamento de fases e gates](docs/10-Acompanhamento/README.md) · [Arquitetura híbrida](docs/03-Arquitetura/Arquitetura-Hibrida.md) · [Baselines, orçamentos e fuzzing](docs/09-Experimentos/Baselines-e-Limites-do-Nucleo.md) · [Registro de ADRs](docs/08-ADRs/Registro.md) · [Critérios de aceite](docs/06-Qualidade/Criterios-de-Aceite.md)

![Dashboard do Cerberus](docs/assets/screenshots/dashboard.png)

---

## Para que serve o projeto

O Cerberus ajuda jogadores, modders e revisores no Windows a inspecionar **mods** (`BepInEx`, `MelonLoader`, pacotes `Thunderstore`/`Vortex`), **launchers**, **instaladores** e **arquivos compactados** (`.zip`, `.7z`, `.rar`) de origem incerta **antes de executá-los**.

### O que ele entrega na prática

- **Leitura inerte em sandbox real no Windows:** nenhum arquivo selecionado é executado no host. Bytes desconhecidos são lidos exclusivamente dentro de um processo worker isolado em `AppContainer LPAC` (sem acesso a disco arbitrário nem rede) e `Job Object` com limite de memória, tempo e processo único.
- **Inspeção multi-camada:** combina formato por magic bytes, lista de hashes SHA-256, verificação **Authenticode offline** (`WinVerifyTrust`), parser PE32/PE64/.NET, **13 regras YARA-X** originais (`CRB-0001` a `CRB-0013`), descompressão limitada de `ZIP`, `7z` e `RAR`, classificadores **LightGBM** nativos em Rust e ferramentas externas contidas (`Detect It Easy 4.0.0`).
- **Veredito honesto com cobertura e lacunas explícitas:** separa **Risco** (`Ameaça identificada`, `Suspeito`, `Ausência de evidências detectadas`, `Inconclusiva`), **Confiança** e **Cobertura** por estágio (`StageRecord`). Arquivo cifrado, truncado ou acima do orçamento nunca aparece como "limpo".
- **Histórico local e Mapa de Evidências:** grava relatórios em `historico.sqlite`, permite busca instantânea por SHA-256 (CLI e UI) e projeta um grafo determinístico (`evidence → subject`, `contains`, `matched_rule`).
- **Cerberus Sentinel (explorador nativo em Win32/COM, somente leitura):** captura snapshots de processos (`ProcessKey` resistente a reúso de PID), módulos/DLLs e contagem de regiões executáveis privadas por PID, serviços, **drivers (`SERVICE_DRIVER`)**, sockets TCP/UDP e **cache DNS**; verifica postura real de firewall (`INetFwPolicy2`), Defender, **Registro (`Run`/`RunOnce`/`Winlogon`/`IFEO`)**, **Tarefas Agendadas**, **assinaturas WMI (`root\subscription`)**, `SFC`/`DISM` e FIM; lê arquivos `.xml`/`.evtx` e canais do Windows Event Log via `wevtapi.dll`, correlacionando tudo em `InvestigationCase` e `OracleCaseView` sanitizado contra *prompt injection*.

### O que o Cerberus NÃO faz (limites declarados)

- Não é antivírus em tempo real nem instala driver de kernel (`ksi.sys`, minifiltro, proxy TLS ou serviço residente privilegiado).
- Não desempacota nem lê internamente instaladores proprietários/NSIS/Inno/MSI como contêineres nativos no parser (lê os bytes como objeto único/regras, salvo extração externa).
- Não move arquivos sem você pedir: a quarentena automática do desktop vem desligada e, ligada, só move "ameaça identificada" ([ADR-022](docs/08-ADRs/ADR-022-Quarentena-Real.md)).

---

## Estilo do projeto

O Cerberus une **estética Game HUD 16-bit Lo-Fi** na interface com **disciplina estrita de engenharia e segurança** no núcleo.

### Estilo visual (Lo-Fi 16-bit Game HUD)

![Cena lo-fi do Cerberus](frontend/src/assets/art/scene-window.png)

- **Paleta acolhedora e legível:** tema escuro ameixa/plum (`#150f19` / `#1f1624`) com acentos em rosa pastel (`#f2a7c8`), lilás (`#d6b1ec`), âmbar (`#f2c879`), menta (`#93d9a6`) e coral (`#f08ea1`), chanfros pixelados (`pixel-bevel`) e grade CRT opcional (desligada por padrão).
- **Tipografia dupla (`Silkscreen` + `Atkinson Hyperlegible`):** títulos e emblemas usam `Silkscreen` para o clima retrô; hashes, caminhos, tabelas e explicações usam `Atkinson Hyperlegible Next` e `Atkinson Hyperlegible Mono` com algarismos tabulares para não confundir `0`/`O` ou `1`/`l`/`I`.
- **Acessibilidade e privacidade (`SEC-02`):** contraste `WCAG 2.1 AA` verificado por `@axe-core/playwright` (sem substituir validação manual completa), controles de movimento (`Seguir sistema`, `Reduzido`, `Desativado`) e **zero requisições externas**.
- **Companheiros em pixel art (6 gatos × 6 poses):** sprites próprios em [cats/](frontend/src/assets/cats/momo-wave.png) que reagem ao estado da sessão (`Parado`, `Analisando`, `Achou algo`, `Explicando`, `Repouso`, `Oi!`):

| Companheiro | Sprite | Papel e estilo |
| :---: | :---: | :--- |
| **Momo** | ![Momo](frontend/src/assets/cats/momo-wave.png) | **Guardiã Tricolor** — Calico de lencinho rosa, anfitriã do Dashboard |
| **Sumi** | ![Sumi](frontend/src/assets/cats/sumi-wave.png) | **Sentinela Noturna** — Gato preto de olhos dourados e sininho menta |
| **Yuki** | ![Yuki](frontend/src/assets/cats/yuki-wave.png) | **Inspetora Lunar** — Branca e felpuda, olhos bicolores e laço rosa |
| **Tora** | ![Tora](frontend/src/assets/cats/tora-wave.png) | **Tigrado Lo-Fi** — Laranja listrado de cachecol menta |
| **Kuro** | ![Kuro](frontend/src/assets/cats/kuro-wave.png) | **Siamês Espresso** — Creme com máscara café e coleira lilás |
| **Nori** | ![Nori](frontend/src/assets/cats/nori-wave.png) | **Analista de Óculos** — Cinza de peito branco, curiosa e metódica |

### Estilo de engenharia

- **Nenhuma regra de negócio no banco (`ADR-001` / `DB-01`):** o domínio e a política em Rust decidem tudo; os bancos SQLite usam tabelas `STRICT` apenas para persistência e integridade estrutural.
- **ML como sinal subordinado (`ADR-015`):** modelos estatísticos nunca dão veredito `Ameaça identificada` nem rebaixam hash ou YARA — o teto é `Suspeito`, e apenas depois de passar em auditoria de vazamento (`ML-01`), teste selado (`ML-02`), paridade/custo (`ML-03`) e falsos positivos em software de jogos (`GAME-01`).
- **Evidência antes de promoção:** toda mudança arquitetural ou de contrato tem ADR próprio ([Registro de ADRs](docs/08-ADRs/Registro.md)), testes catalogados ([Catálogo de Testes](docs/06-Qualidade/Catalogo-de-Testes.md)) e experimentos reproduzíveis.

---

## Interface Desktop & Protótipo (`frontend/`)

O aplicativo desktop combina **Tauri 2** (janela WebView2 + ACL explícita de **17 comandos** + CSP local estrita) com **React 19 + TypeScript + Vite**.

| Resultado, distribuição & cobertura | Sentinel (processos, rede, persistência e drivers) |
| :---: | :---: |
| ![Resultado da análise](docs/assets/screenshots/resultado-grafo.png) | ![Cerberus Sentinel](docs/assets/screenshots/sentinel.png) |
| **Cerberus Studio (10 áreas modulares)** | **Seleção de Companheiros (6 gatos × 6 poses)** |
| ![Cerberus Studio](docs/assets/screenshots/studio.png) | ![Companheiros do Cerberus](docs/assets/screenshots/companheiros.png) |

**O que já usa o núcleo Rust no desktop vs. o que segue simulado:**
- **Real no executável desktop (`cerberus-desktop`):** seleção de arquivos/pastas pelo diálogo nativo, escolha de perfis (`rapido`, `inteligente`, `completo`), carga automática dos modelos instalados via `cerberus models install` (`%LOCALAPPDATA%\Cerberus\models`), varredura no worker LPAC (`scan_files`), histórico em `%LOCALAPPDATA%\Cerberus\historico.sqlite` (com busca por SHA-256 e limpeza na UI), projeção de grafo compartilhada com a CLI e os **10 comandos do Sentinel** (`sentinel.sqlite`, snapshots Win32, módulos/regiões por PID, Registro/Tarefas/WMI/Drivers/DNS/Firewall, `SFC`/`DISM`/FIM, replay `.xml`/`.evtx`, consulta sob demanda ao Event Log e varredura por PID).
- **Também real no desktop:** **Quarentena** (cofre em `%LOCALAPPDATA%\Cerberus\quarentena`, automática opcional e desligada por padrão) e busca da **Biblioteca** na coleção oficial (sem LLM).
- **Prévia offline / simulada na UI:** execução de DAG no **Studio** (lê relatórios publicados do Lab, sem executor de pipeline em Rust ainda). Veja [README do frontend](frontend/README.md).

---

## Arquitetura utilizada

O projeto adota **Arquitetura Hexagonal (Portas e Adaptadores)** em Rust somada a um **pipeline híbrido em camadas** ([Arquitetura inicial](docs/03-Arquitetura/Arquitetura-Inicial.md) · [Arquitetura híbrida](docs/03-Arquitetura/Arquitetura-Hibrida.md)):

```mermaid
flowchart LR
    subgraph HOST["Host Local · Fronteira Confiável"]
        CORE["Núcleo e Política em Rust (0.7.0)"]
        CORE --> ML["Camada 2 · LightGBM Nativo (src/engines/ml.rs)"]
        CORE --> SIG["Authenticode Offline (WinVerifyTrust)"]
        CORE --> DB1[("historico.sqlite")]
        CORE --> DB2[("sentinel.sqlite")]
        CORE --> DB3[("ledger.sqlite")]
    end
    subgraph LPAC["Worker Isolado · AppContainer LPAC + Job Object"]
        WRK["cerberus worker (src/worker/)"] --> PARSE["Parsers: PE · EMBER v3 · ZIP · 7z · RAR · YARA-X"]
    end
    subgraph TOOLBOX["Camada 3 · AppContainer por Ferramenta"]
        DIE["Detect It Easy 4.0.0 (diec.exe)"]
    end
    U["CLI ou App Desktop (Tauri 2)"] --> CORE
    FILES["Arquivos selecionados (somente leitura)"] -->|Leitura controlada| WRK
    CORE <-->|Pipe tipado + Budget + FeatureVector| WRK
    CORE -->|Perfis inteligente, completo ou personalizado| DIE
    SENT["Sentinel Win32/COM dinâmico + wevtapi"] --> CORE
```

### Camadas e bancos isolados

| Camada | O que faz | Onde roda | Estado atual |
| :--- | :--- | :--- | :--- |
| **1 · Determinística** | Magic bytes, PE (`goblin`), `ZIP`/`7z`/`RAR`, `YARA-X 1.23`, hashes, Authenticode | Worker LPAC + Núcleo | **Entregue** (contrato `0.11.0`) |
| **2 · ML Estático** | Extração EMBER v3 em Rust (`2.568` cols) + inferência LightGBM calibrada | Extração no Worker; inferência no Núcleo | **Entregue** (`.NET` ativo em DLL `.NET`; `Win64`/`Win32` em shadow) |
| **3 · Eng. Reversa** | `Detect It Easy 4.0.0` (`diec.exe`), futuro `capa` e `FLOSS` | AppContainer por ferramenta | **DiE entregue** (`EXP-08`); `capa`/`FLOSS` na fatia `H5` |
| **4–6 · Emulação / Dinâmica / LLM** | `Speakeasy` sem rede (`H7`), relatórios `CAPEv2` (`H9`), `Knowledge` + LLM local (`H8`) | Sandbox / Lab / Offline | **Planejadas** (`EMU-01` / `LLM-01` `BLOCKED`) |

- **Perfis na CLI e Desktop (`--profile`):** `rapido` (padrão), `inteligente` (aciona ferramentas externas só sob gatilho da política), `completo` e `personalizado` (`--tools`, na CLI).
- **Bancos SQLite isolados (`DB-01`):** `historico.sqlite` (histórico e cursores de grafo), `sentinel.sqlite` (snapshots, eventos e bookmarks do Sentinel) e `ledger.sqlite` (avaliações de engenharia `eval`).

### Estrutura do repositório

| Pasta | Papel |
| :--- | :--- |
| `src/` | Núcleo Rust: `domain/`, `parsers/`, `engines/`, `worker/` (`AppContainer LPAC` + `Job Object`), `sentinel/` (processos, rede/DNS, persistência/COM, integridade, `wevtapi`/timeline, correlação), `store/`, `models.rs`, `tools.rs`, `eval.rs` |
| `frontend/` | Interface React 19 + TypeScript + Vite + assets pixel art + testes Vitest/Playwright + shell desktop Tauri 2 em `frontend/src-tauri/` |
| `lab/` | Laboratório Python 3.12 (`uv` + MLflow) para ingestão EMBER2024, splits temporais, treino, calibração isotônica e Gaming Benchmark |
| `models/` & `rules/` | Manifestos JSON (`cerberus-lgbm/1`) e pacote base YARA-X (`rules/cerberus-base.yar`, 13 regras) |
| `fuzz/`, `tests/`, `tools/` | Alvos `libFuzzer`, suíte `T-*`, scripts de release/SBOM e validador documental |
| `docs/` | Vault Obsidian completo (ADRs, contratos, pesquisa, experimentos e acompanhamento) |

---

## Modelos ML e limitações declaradas

O extrator nativo em Rust (`src/parsers/pe_features.rs`) reproduz **2.394** das **2.568** colunas **EMBER v3** direto dos bytes (`0` divergências em `EXP-06` e `EXP-12`; `174` colunas `MISSING` saem como `NaN`). Os três modelos próprios usam LightGBM com calibração isotônica:

| Modelo | Domínio | Teste Selado `ML-02` (`EXP-13`) | Challenge Set Evasivo | Status na Política `0.7.0` |
| :--- | :---: | :--- | :--- | :--- |
| **`lgbm-ember2024-g1`** | `pe64` | `n=119.993` · **Recall `87,2%`** · **FPR `0,09%`** | **`7,0%`** (`57/814` Win64 — limitação relevante) | **Shadow mode** (FPs em PyInstaller/`Heroic` e Debug no `GAME-01`) |
| **`lgbm-ember2024-win32-g1`** | `pe32` | `n=359.994` · **Recall `88,6%`** · **FPR `0,11%`** | `38,2%` (`1.233/3.225` Win32) | **Shadow mode** (deriva mensal pede recalibração; FPs em AutoHotkey/NSIS/MO2) |
| **`lgbm-ember2024-dotnet-g1`** | `dotnet` | `n=59.953` · **Recall `79,1%`** · **FPR `0,13%`** | **`60,2%`** (`499/829` .NET) | **Ativo em DLL `.NET`** até `Suspeito` (`0` FP em `26.487` DLLs / `3.175` grupos Thunderstore) |

![Avaliação Selada e Deriva Mensal](docs/assets/charts/ml-sealed-and-drift.png)

> Para detalhes de **baselines (`LR`, `RF`), ablações (`A3`, `A4`), modelos planejados (`G2–G6`, `Fusion`, `Foundation-Sec-8B`), orçamentos internos e campanha de fuzzing (`32,5M` execuções no `libFuzzer`, sem provar ausência de vulnerabilidades fora do escopo testado)**, consulte [Baselines, orçamentos e fuzzing](docs/09-Experimentos/Baselines-e-Limites-do-Nucleo.md).

---

## O que precisa baixar e como executar

### Requisitos

- **CLI (`cerberus`):** Windows 10/11 (`x64`), **Rust `1.100.0`** (`rust-toolchain.toml`) e **MSVC C++ Build Tools + Windows SDK**.
- **Desktop / Web (`frontend/`):** **Node.js + npm** (testado com Node `24.16.0` / npm `11.13.0`), **WebView2** (pré-instalado no Windows 11) e **Microsoft Edge** (para `test:e2e`).
- **Downloads opcionais (fora do Git):**
  - **Modelos ML (`~20,6 MiB`):** manifestos estão em `models/`, mas os arquivos `modelo.txt` ficam fora do Git até fechamento jurídico dos termos do EMBER2024 ([ADR-015](docs/08-ADRs/ADR-015-Classificador-Estatico.md)). Sem eles o scanner funciona normalmente; quando gerados pelo `lab/`, instale com `cerberus models install <manifest.json>` para que CLI e desktop os carreguem automaticamente.
  - **Detect It Easy `4.0.0`:** baixe `die_win64_4.0.0.zip` do `horsicq/DIE-engine` e instale via `cerberus tools install die <pacote.zip>`.
  - **Cerberus Lab (`lab/`):** Python 3.12 + `uv` (e datasets EMBER2024 via `uv run cerberus-lab ingest --download`, opcional).

### Comandos principais

```powershell
# Compilar a CLI em modo release
cargo build --release --locked

# Abrir App Desktop (Tauri 2 + núcleo Rust) ou usar abrir-cerberus.bat
cd frontend && npm ci && npx tauri dev

# Analisar um arquivo ou mod com regras base e histórico SQLite
.\target\release\cerberus.exe scan --rules rules\cerberus-base.yar --history historico.sqlite C:\caminho\do\mod.zip

# Instalar modelo ML verificado para CLI e Desktop
.\target\release\cerberus.exe models install models\lgbm-ember2024-dotnet-g1\manifest.json

# Sentinel (snapshots, drivers/DNS, persistência, integridade, replay .xml/.evtx e Event Log)
.\target\release\cerberus.exe sentinel snapshot --db sentinel.sqlite
.\target\release\cerberus.exe sentinel integrity
.\target\release\cerberus.exe sentinel inspect <pid>
.\target\release\cerberus.exe sentinel replay arquivo.evtx --db sentinel.sqlite
.\target\release\cerberus.exe sentinel eventlog --channel System --limit 50
```

<details>
<summary>Verificação local (Rust CI, Frontend/E2E, Docs e Release)</summary>

```powershell
# Núcleo Rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Frontend Web
cd frontend
npm run lint
npm test
npm run build
npm run test:e2e

# Validador do vault Markdown e skills (requer PyYAML)
python tools\validar_documentacao.py

# Empacotar release local (binários, regras, SBOMs CycloneDX, SHA256SUMS)
pwsh tools\package_release.ps1 -Out dist
```

</details>

---

## Estado do projeto e limitações atuais

| Frente | Estado atual | Principais pendências / bloqueios |
| :--- | :--- | :--- |
| **F0 · Fundação & F1 · Worker LPAC** | Concluídas no escopo inicial | Fila concorrente e cancelamento (`AR-02`, `NOT TESTED`) |
| **F2 · Detecção Estática** | Plano mínimo entregue (`0` FP forte em `8.000` benignos + `1.886` PEs de jogos) | `DET-03` (`BLOCKED`, sem corpus autorizado de malware) e `libFuzzer` em 7z/RAR |
| **F3 · Histórico & Grafo** | Entregues em SQLite v2 + projeção Rust compartilhada | `PERF-01` ponta a ponta em `scan --history` e queda física de energia (`DB-02` parcial) |
| **F4 · Desktop & F5 · Release** | App funcional com perfis, modelos instalados, histórico/SHA-256 e Sentinel completo | Arquivos `LICENSE-*` na raiz, teste em Windows limpo (`REL-01` `BLOCKED`), validação manual de acessibilidade (`UX-DESKTOP-01`) e tag `v*` |
| **P1 / P5 · ML & Híbrida** | `H0–H4` entregues; DLL `.NET` ativa na política `0.7.0` | Volume nativo para `GAME-01`, licença de redistribuição dos pesos EMBER2024, fatias `H5`–`H9` |
| **P2 · Cerberus Sentinel** | `S0–S4` ampliados em Rust/Win32/COM próprios (`T-SENT-01..07`) | Matriz multi-build Windows 10/11 (`WIN-01` parcial), `S5` (`lab/sentinel/`) e eventual `FerrisETW` (`S6`) |
| **Cerberus Studio & Knowledge** | Dossiê `R0` + `#/studio` (10 áreas) e `#/knowledge` (protótipo local) | `ADR-019`, catálogo `studio.sqlite`, executor real de DAG; `Knowledge K1–K8` congelados até consolidação da F2 |

---

## Licença, Contribuição e Segurança

- **Licença:** código próprio sob [MIT](LICENSE-MIT) ou [Apache-2.0](LICENSE-APACHE), à escolha de quem usa (© 2026 Gabriel Meurer). Termos específicos de terceiros — incluindo **UnRAR 7.1**, tabela de ordinais do `pefile` e `@cfworker/json-schema` — constam em [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **Contribuições:** leia [CONTRIBUTING.md](CONTRIBUTING.md) e a [política de revisão por risco](docs/governance/PR_REVIEW_POLICY.md). **Nunca envie malware real, cracks, tokens ou amostras de terceiros em PRs.**
- **Vulnerabilidades:** siga as orientações privadas em [SECURITY.md](SECURITY.md).
