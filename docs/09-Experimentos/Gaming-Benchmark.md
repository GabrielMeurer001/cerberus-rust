---
id: EXP-09
title: Cerberus Gaming Benchmark
status: vigente
owner: deteccao
updated: 2026-11-19
---

# Cerberus Gaming Benchmark

[Modelos especializados](../02-Pesquisa/Modelos-Especializados.md) · [EXP-05](Corpus-de-Mods.md) · [EXP-06](Paridade-de-Features.md) · [EXP-07](Modelos-Externos.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

**Pergunta.** Qual é a taxa de falsos positivos de cada detector (regras, ML, DiE, capa, Structure, fusão) em software legítimo ligado a jogos, por categoria, com limite estatístico declarado?

**Por que.** O corpus atual tem cerca de 8 mil benignos de uma máquina (System32 e mods), com rótulo por origem. Isso sustentou o `DET-02` provisório, mas não cobre launchers, anticheats, instaladores de jogos e executáveis protegidos, justamente os que se parecem com malware.

## Categorias

Jogos, launchers, anticheats, instaladores, engines e runtimes, DLLs, executáveis empacotados (UPX e similares legítimos), software protegido e mods. Cada item recebe categoria, produto, versão, fonte, data de coleta e licença da fonte.

## Fontes e restrições

| Fonte | Uso permitido | Restrição |
| --- | --- | --- |
| Instalações próprias do mantenedor (Steam, GOG, Epic, itch.io) | extrair features e metadados localmente | o acordo do Steam proíbe engenharia reversa e redistribuição; nada é publicado nem copiado; termos de GOG e itch.io não verificados |
| Manifestos do winget (MIT) | URL e SHA-256 do instalador oficial; baixar, extrair features e apagar | cada programa tem licença própria: guardar hash e features, nunca o binário |
| Releases oficiais no GitHub de projetos open-source de jogos | baixar, conferir o SHA-256 publicado pelo GitHub, extrair features localmente | licença de cada projeto registrada no manifesto; binários fora do git |
| Thunderstore | API pública de pacotes; mods BepInEx (.NET) | termos não verificados |
| Modrinth | avaliação, como no EXP-05 | **os termos proíbem usar os dados para treinar IA**: nunca entra em treino; fora desta rodada |
| Nexus Mods | chave pessoal para uso pessoal ou de teste | 500 requisições por hora; app público exige registro |
| Runtimes de engine (Unity Player, pré-requisitos da Unreal, Godot) | lista de hashes benignos | condições de redistribuição não verificadas |
| Assemblage (890 mil PEs compilados do GitHub) | benignos de compilador, não de jogos | subconjunto licenciado com termos próprios |

Coleta só de fontes autorizadas, com limite de requisições e User-Agent genérico. Nada de malware real é guardado.

## Protocolo

1. Manifesto imutável por rodada: fonte, categoria, produto, versão, SHA-256, data e licença.
2. Features e metadados em Parquet fora do git; binários apagados depois da extração quando a fonte não permite guardá-los.
3. Deduplicação por SHA-256 e agrupamento por produto e versão: o limite 3/n usa grupos independentes, não arquivos.
4. Avaliação por `cerberus eval` com cada detector em shadow, mais o lab para os modelos.
5. Reporte por categoria: n de grupos, alertas, FPR e limite superior de 95%.

## Rodada 1 · 2026-11-19

### Coleta

- **Instalações locais:** Steam (`steamapps/common`), Epic, Riot (VALORANT e Riot Client), Battle.net, EA, Ubisoft, Xbox, Riot Vanguard e EasyAntiCheat, além de `Program Files`, `Program Files (x86)`, `%LOCALAPPDATA%\Programs` e `C:\Windows`. Pastas de origem incerta (`Temp`, `Downloads`, lixeira, `SoftwareDistribution`, `Installer`, `Prefetch`) ficam fora.
- **Downloads oficiais:** 18 releases do GitHub, cada uma conferida pelo SHA-256 que o GitHub publica para o asset, e o RetroArch 1.22.2 do buildbot do libretro, cujo hash foi registrado na coleta. O manifesto fica em `corpus/local/benign_downloads/manifesto.jsonl`, com repositório, tag, asset, URL, licença e SHA-256.
  - Projetos: Godot, BepInEx, DuckStation, mGBA, DOSBox Staging, xemu, Cemu, melonDS, RPCS3, Flycast, RetroArch, Luanti, OpenRA, OBS, Mod Organizer 2, r2modman, Moonlight, PresentMon e Heroic.
  - Sem asset Windows x64 estável nas últimas releases: PCSX2, PPSSPP, Cataclysm-DDA, Warzone 2100, OpenTTD, Thyme, Sunshine, Playnite e SpecialK.
  - O script é `tools/ml/baixar_benignos_jogos.py`. O 7-Zip abre `.7z` e instaladores NSIS numa pasta própria; nada é executado.
- **Mods:** 422 PEs dos pacotes Thunderstore do EXP-05.
- **Leitura inerte:** `cerberus-lab collect-benign` lê os bytes e, nos zips, os membros em memória. Ele vetoriza no extrator EMBER v3 de referência (o oráculo do EXP-06) e grava categoria, produto e origem por linha. A coleta é retomável.

| | PEs |
| --- | ---: |
| Coletados (SHA-256 únicos) | 68.316 |
| Presentes no EMBER2024 (qualquer zip), removidos | 599 |
| Avaliados | 67.717 |
| PE64 nativo (domínio do núcleo) | 23.470 em 6.524 grupos |
| PE64 .NET | 3.927 em 141 grupos |
| PE32 (o núcleo se abstém) | 40.316 em 7.891 grupos |

Um grupo é a categoria somada ao produto, que é a pasta do produto abaixo da raiz da fonte. No `C:\Windows`, o grupo vai até o segundo nível, então cada componente do `WinSxS` vira um grupo. Isso torna o limite por grupo do Windows otimista, e por isso o limite por arquivo é o número de referência ali.

### ML · G1 no limiar operacional (0,993626)

A trava do EXP-07 confere que nenhum avaliado está no `training_scope` do oficial (`ember2024/Win64_train`). O teste selado do G1 não foi aberto.

| Estrato | n arquivos | FP | Limite 95% (arquivos) | n grupos | FP grupos | Limite 95% (grupos) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| PE64 nativo | 23.470 | 6 | 0,050% | 6.524 | 2 | 0,096% |
| PE64 .NET | 3.927 | 0 | 0,076% | 141 | 0 | 2,1% |
| PE32 | 40.316 | 13 | 0,051% | 7.891 | 10 | 0,21% |

PE64 nativo por categoria:

| Categoria | n arquivos | FP | Limite 95% (arquivos) | n grupos | Limite 95% (grupos) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Windows | 15.613 | 0 | 0,019% | 6.396 | 0,047% |
| Aplicativos | 6.203 | 1 | 0,076% | 85 | 5,5% |
| Launchers | 582 | 0 | 0,51% | 12 | 22% |
| Emuladores (OSS) | 388 | 0 | 0,77% | 9 | 28% |
| Ferramentas de jogo (OSS) | 315 | 5 | 3,3% | 6 | 58% |
| Jogos instalados | 269 | 0 | 1,1% | 9 | 28% |
| Jogos (OSS) | 87 | 0 | 3,4% | 2 | 78% |
| Anticheats | 7 | 0 | 35% | 2 | 78% |
| Mods | 4 | 0 | 53% | 1 | 95% |
| Engines (OSS) | 2 | 0 | 78% | 2 | 78% |
| **Ligados a jogos (soma das 8 últimas)** | 1.654 | 5 | 0,63% | 43 | 11% |

**Os 6 FP no PE64 nativo, revisados um a um:**

| Arquivo | Produto | G1 | Oficial | Leitura |
| --- | --- | ---: | ---: | --- |
| `nile.exe` | Heroic 2.22.4 | 0,9992 | 0,9977 | PyInstaller *onefile*, sem assinatura (cliente Amazon Games) |
| `gogdl.exe` | Heroic 2.22.4 | 0,9988 | 0,9979 | PyInstaller *onefile*, sem assinatura (cliente GOG) |
| `importertest.exe` | RivaTuner Statistics Server (SDK) | 0,9986 | 0,9987 | executável de teste do SDK, 14 KiB, sem assinatura |
| `galaxycommunication.exe` | Heroic 2.22.4 | 0,9968 | 0,9557 | *stub* de compatibilidade, 60 KiB, sem assinatura |
| `legendary.exe` | Heroic 2.22.4 | 0,9967 | 0,9949 | PyInstaller *onefile*, sem assinatura (cliente Epic) |
| `epicgameslauncher.exe` | Heroic 2.22.4 | 0,9949 | 0,9857 | *stub* de compatibilidade, 147 KiB, sem assinatura |

O oficial do EMBER2024 dá score acima de 0,95 aos mesmos seis arquivos. A classe vem do dado de treino, não de um defeito do G1: PyInstaller *onefile* sem assinatura e *stubs* pequenos sem assinatura são comuns entre o malware do EMBER2024. Abaixo do limiar, os próximos três (0,93 a 0,97) são DLLs e executáveis do Windows assinados pela Microsoft (`mcupdate_genuineintel.dll`, `wpbbin.exe`, `mpgear.dll`).

### Regras de produção

`cerberus eval` (política 0.5.0, `rules/cerberus-base.yar`, lista de hashes vazia) sobre os 1.886 PEs soltos das categorias de jogos: launchers, jogos instalados, anticheats, emuladores e ferramentas. Os membros de zip ficam fora, porque o `eval` lê caminhos. O manifesto é `corpus/local/manifest_exp09.json`.

| | Resultado |
| --- | --- |
| Suspeitos | **0 de 1.886** arquivos (limite de 95%: 0,16%), 0 de 33 grupos (limite: 8,7%) |
| Inconclusivos | 13 (cobertura de 99,3%); 7 depois da correção do leitor PE (99,6%) |
| Latência | p50 de 49 ms, p95 de 206 ms |

As regras não sinalizam os PyInstaller do Heroic que o G1 sinaliza. Os 13 inconclusivos são lacunas honestas, não alertas:

- **7 acima do orçamento de parsing de 64 MiB.** São `GameAssembly.dll` (BloonsTD6, Phasmophobia), dois do RE Requiem, um do RetroArch, `vgk.sys` (Vanguard) e um do Riot Client.
- **6 com erro do goblin.** São 2 DLLs do Riot Client (Voicemod), com `cannot map exception_rva`, e 4 executáveis do Ubisoft Connect, com `cannot map tls callback`. Todos são PEs legítimos: o diretório de exceções ou a tabela TLS aponta para fora das seções mapeadas, e o modo estrito do goblin derrubava o PE inteiro. **Corrigido no mesmo dia:** como o Cerberus não usa essas duas tabelas, o leitor repete o parse estrito numa cópia com os dois diretórios zerados e só aceita o resultado se o resto do PE for válido (`T-PE-01`). Na nova passada, os 6 ficaram completos e sem evidência: 1.879 completos, 7 parciais por orçamento e 0 suspeitos. Os 171 casos com SHA-256 divergente nessa passada são arquivos que os launchers atualizaram depois da coleta, não mudanças de avaliação.

## Conclusões

- **G1 em PE64 nativo fora de jogos está dentro de 0,1%** por arquivo (Windows 0,019%, aplicativos 0,076%). No agregado de 23.470 arquivos, o limite é 0,050%.
- **Em software ligado a jogos, o G1 falha o `GAME-01`.** São 5 FP em 1.654 arquivos, todos de um único produto (Heroic). Mesmo sem eles, 1.649 arquivos dão no máximo um limite de 0,18% por arquivo, e as categorias têm de 2 a 12 grupos, longe dos cerca de 3.000 grupos que um limite de 0,1% exige.
- **PyInstaller sem assinatura é a classe de FP a tratar** antes de o ML sair do shadow. Os caminhos são o roteador da H3, que reconhece o empacotador pelo DiE e trata o score do PE externo como pouco confiável, e a análise do conteúdo empacotado. Baixar o limiar não resolve: os scores passam de 0,99.
- **O ML continua em shadow**, sem efeito em veredito. O resultado não muda nenhuma avaliação entregue ao usuário.
- **As regras de produção ficam em 0 de 1.886.** O número sustenta o `DET-02` em software de jogos, mas com poucos grupos: 33 grupos dão limite de 8,7%.
- **Achado de cobertura, já corrigido:** diretórios de exceções e TLS inválidos derrubavam a estrutura de PEs legítimos de launchers. Como o leitor ignora essas tabelas, que não usa, os 6 casos foram recuperados. Os 7 parciais restantes passam do orçamento de parsing de 64 MiB, que é um limite deliberado.

## Limitações

- Uma máquina e uma rodada. As categorias de jogo têm poucos grupos independentes. Volume suficiente pede mais produtos, não mais arquivos do mesmo produto.
- A Steam mostra só 31 pastas, e várias são demos ou atalhos sem binário. Anticheats e mods em PE64 nativo são quase inexistentes, porque os mods BepInEx são .NET.
- O DiE, o capa, o Structure e a fusão não rodaram: a H3 ainda não existe, e o DiE roda só em `--profile completo`.
- O agrupamento por pasta não separa versões dentro de uma mesma pasta, e o agrupamento do `WinSxS` é otimista.
- Instaladores de jogos (setup NSIS e Inno) não entraram como categoria própria. Os instaladores baixados foram abertos e seus PEs entraram nas categorias do produto.

## Reprodução

```text
python -I tools/ml/baixar_benignos_jogos.py corpus/local/benign_downloads
cd lab
uv run cerberus-lab collect-benign --source game=<pasta>@1 ... --out-dir ../corpus/local/benign_gaming
uv run cerberus-lab eval-benign --mlflow-uri sqlite:///mlflow.db
cd ..
cerberus eval corpus/local/manifest_exp09.json --out corpus/local/runs_exp09 --hashes <lista vazia> --rules rules/cerberus-base.yar
```

Saída: `lab/artifacts/external/benign_eval.json` e o MLflow `cerberus-lab-benign`. Os caminhos e os vetores ficam fora do git.

## Critério

`GAME-01` em [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md).
