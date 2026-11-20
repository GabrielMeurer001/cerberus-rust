---
id: EXP-09
title: Cerberus Gaming Benchmark
status: vigente
owner: deteccao
updated: 2026-11-20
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

## Rodada 2 · 2026-11-20 · mods do Thunderstore e veredito por domínio

**Por que.** Na rodada 1, as categorias ligadas a jogos ficaram com 2 a 14 grupos. Os 422 PEs de mods do EXP-05 viravam um grupo só, porque o produto era a pasta da comunidade. Para chegar perto dos 2.995 grupos que um limite de 0,1% exige com zero FP, a rodada 2 sorteia pacotes independentes.

### Coleta

- **Amostra:** 6.000 pacotes sorteados com semente 20261119 entre os 83.813 do índice público do Thunderstore (`/api/experimental/package-index/`, SHA-256 `c3d1b0f6…`, 133.699 pacotes). Entraram só a última versão de cada pacote e só pacotes de até 2 MiB. O script é `tools/ml/baixar_amostra_thunderstore.py`, com 2 requisições por segundo e User-Agent genérico.
- **Resultado:** 6.000 baixados e 0 erros. O manifesto `corpus/local/benign_thunderstore/manifesto.jsonl` guarda o índice, a amostra e o URL, os bytes e o SHA-256 de cada pacote.
- **Leitura inerte:** `collect-benign --source mod=…@2` leu os membros dos zips em memória. O produto é `autor/pacote`. Depois da extração, os zips foram apagados (1,5 GB); ficam o manifesto e as features.
- **Volume:** 2.893 pacotes de 2.280 autores tinham pelo menos um PE, num total de 3.378 PEs. Os demais pacotes são só assets, configuração ou modpacks. Por domínio, são 3.352 .NET, 24 PE64 nativos e 2 PE32 nativos; 26 já estavam no EMBER2024 e saíram.

### Avaliação

`cerberus-lab eval-game` pontua cada benigno no modelo do seu domínio, como o núcleo faz, no limiar do manifesto: .NET no `lgbm-ember2024-dotnet-g1`, PE64 nativo no G1 e PE32 nativo no Win32. O limite de 95% vem por arquivo, por grupo (categoria + produto) e por autor. As rodadas 1 e 2 entram juntas, deduplicadas por SHA-256. Saíram 2.482 hashes presentes em algum zip do EMBER2024; o índice agora inclui os subconjuntos Win32 e Dot_Net, por isso o número subiu em relação à rodada 1. Na rodada 1, os pacotes Thunderstore do EXP-05 foram reagrupados um por pacote, pelo nome do zip.

| Categoria | Arquivos | FP | Grupos | FP grupos | Limite 95% (grupos) | Veredito |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Windows | 34.109 | 0 | 13.421 | 0 | 0,022% | pass |
| **Mods .NET** | 3.666 | 0 | 3.175 (2.409 autores) | 0 | **0,094%** | **pass** |
| Mods nativos (PE64 e PE32) | 28 | 1 | 25 | 1 | 18% | insuficiente |
| Mods (todos os domínios) | 3.694 | 1 | 3.184 | 1 | 0,149% | fail |
| Aplicativos | 28.955 | 6 | 96 | 4 | 9,3% | insuficiente |
| Launchers | 817 | 0 | 14 | 0 | 19% | insuficiente |
| Jogos instalados | 542 | 0 | 10 | 0 | 26% | insuficiente |
| Emuladores (OSS) | 389 | 0 | 9 | 0 | 28% | insuficiente |
| Ferramentas de jogo (OSS) | 339 | 6 | 6 | 2 | 73% | insuficiente |
| Jogos, engines e anticheats | 289 | 0 | 2 cada | 0 | 78% | insuficiente |

**O FP novo, revisado:** `BuyableShotgun0.dll`, do pacote `sweaty_bois/BuyableShotgun_for_0_Credits` 1.0.1, com score 0,9997 no G1 e 59 KiB. É uma DLL nativa x64 em build de Debug do MSVC (`VCRUNTIME140D`, `ucrtbased`, `.textbss`, `.msvcjmc`). Não tem exports nem assinatura. As strings são só as do runtime de verificação do Debug e o caminho do PDB do autor. É um template vazio de projeto C++, publicado por engano no lugar de um plugin BepInEx. Não faz nada, mas é benigno pela origem e pelo conteúdo lido. A classe é a mesma dos *stubs* do Heroic: PE pequeno, sem assinatura, de toolchain atípica.

Os outros 12 FP são os da rodada 1: os seis PE64 do Heroic e do RivaTuner (tabela acima), três do AutoHotkey (PE32, um deles assinado), o desinstalador NSIS do Unity, o `usvfs_proxy_x86.exe` do MO2 e o `hydra-epic-process.exe` do EXP-11.

**Decisão do dono (20/11/2026).** O booster .NET passa a decidir até suspeito em DLL .NET, o recorte que o núcleo consegue reconhecer e que cobre os mods. Nas duas rodadas, DLLs .NET tiveram 0 FP em 26.487 arquivos (4.113 grupos); o único FP .NET é um executável. Executáveis .NET e PEs nativos continuam em shadow. As regras estão no [ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md). Com a política 0.7.0, a regressão do `cerberus eval` não mudou nenhuma avaliação nos corpora do EXP-05 (3.157 arquivos) e do EXP-09 (1.886 PEs).

**Risco de superajuste.** Nenhum limiar, regra ou exceção foi ajustado depois de ver estes FPs. Qualquer tratamento futuro dessas classes (PyInstaller, *stubs*, builds de Debug) precisa ser validado numa coleta nova, não nesta.

### Sensibilidade · 2026-11-20 · OSS-01

Análise sem novo dado, treino nem repontuação, sobre o `game01_eval.json` das rodadas 1 e 2 ([OSS-01](../02-Pesquisa/OSS-01-Pesquisa-Comparativa.md), OP-011). O gate continua o mesmo; os números abaixo mostram o quanto ele depende da unidade de independência.

**Por autor.** O critério conta grupos de produto e versão. Pacotes de um mesmo autor tendem a compartilhar toolchain e código. Sem FP, o limite unilateral de 95% (Clopper-Pearson) por autor fica assim:

| Estrato | Grupos | Limite por grupo | Autores | Limite por autor |
| --- | ---: | ---: | ---: | ---: |
| Mods .NET | 3.175 | 0,094% | 2.409 | 0,124% |
| Windows (soma) | 13.421 | 0,022% | 18 | 15,3% |
| Windows .NET | 966 | 0,31% | 8 | 31,2% |

O PASS dos mods .NET vale pelo critério. Por autor, o limite passa de 0,1%, porque 2.409 autores ficam abaixo dos 2.995 que o alvo exige. No `C:\Windows` o "autor" é o diretório de primeiro nível e quase tudo é Microsoft. Isso confirma que o limite por grupo do Windows é otimista e que o número de referência ali é o por arquivo.

**Fornecedor ausente.** Os modelos foram treinados no EMBER2024, e todo hash presente em algum zip do EMBER2024 sai antes de pontuar. Nenhum fornecedor do GAME-01 entrou no treino como tal, então a avaliação já é de fornecedor ausente. Falta só a versão por autor, acima.

**Atalho por tipo de PE.** Recorte por domínio e extensão (`tools/ml/sensibilidade_game01.py`):

| Recorte | Arquivos | FP | Limite por arquivo | Grupos | FP grupos | Limite por grupo |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| DLL .NET | 26.487 | 0 | 0,011% | 4.112 | 0 | 0,073% |
| EXE .NET | 624 | 1 | 0,76% | 106 | 1 | 4,4% |
| DLL PE32 nativa | 8.044 | 0 | 0,037% | 2.887 | 0 | 0,10% |
| EXE PE32 nativo | 1.323 | 5 | 0,79% | 450 | 3 | 1,7% |
| DLL PE64 nativa | 17.281 | 1 | 0,027% | 5.239 | 1 | 0,091% |
| EXE PE64 nativo | 3.688 | 6 | 0,32% | 1.171 | 2 | 0,54% |

Doze dos 13 FPs são executáveis: 0,213% de 5.635 EXE contra 0,0019% de 51.812 DLL (Fisher unilateral, p ≈ 9×10⁻¹²). A única DLL é o template de Debug vazio do `BuyableShotgun0.dll`. O recorte "só DLL .NET" da decisão do dono fica do lado certo dessa diferença. Qualquer promoção futura de executáveis precisa de avaliação própria. A contagem de 4.112 grupos aqui difere em 1 dos 4.113 citados acima porque a extensão vem do nome do membro; a diferença não muda o limite na precisão reportada.

**Pareado (McNemar).** Nos benignos, política com e sem ML só divergem no recorte promovido, e o ML nunca rebaixa avaliação. Nas 26.487 DLLs .NET, os pares discordantes são b = 0 (só com ML alerta) e c = 0 (só sem ML alerta), p exato = 1. Nos malignos, o braço sem ML do `ML-02` é "nenhuma detecção", então um McNemar ali só repetiria o recall. A comparação pareada que importa, com as regras como braço, depende de malware rotulado e segue `BLOCKED` com o `DET-03`.

## Rodada 3 · winget · adiada

**Estado: pulada por decisão do dono em 20/11/2026, para quando ele estiver com internet boa.** Nada foi baixado. Esta seção guarda o plano e a estimativa para retomar sem refazer a medição.

**Para que serve.** Medir os falsos positivos do G1 (PE64 nativo) e do Win32 (PE32 nativo) em cerca de 3.000 aplicativos legítimos e independentes. Hoje esses dois modelos só observam (shadow), porque fora do Windows nenhuma categoria de PE nativo tem volume para o limite de 0,1%. Os binários servem só para avaliar, nunca para treinar.

**O que ela não resolve.** O winget enche a categoria "aplicativos", não a de jogos. Só cerca de 600 dos ~16.400 pacotes têm tag de jogo (`game`, `games`, `gaming`, `emulator`, `launcher`, `modding`, `steam`, `minecraft`, `mod`). Jogos instalados e anticheats continuam sem fonte autorizada com volume. Se passar, a rodada permite uma promoção recortada dos modelos nativos, como a do .NET em DLL, e não uma promoção geral.

**Estimativa de peso.** Medida em 20/11/2026 só com `HEAD` nos URLs dos manifestos (`winget show`), sem baixar instaladores. A amostra foi de ~190 pacotes sorteados do índice local de ~16.400.

| Escopo | Pacotes | Peso estimado |
| --- | ---: | ---: |
| Todos | ~16.400 | ~1,3 TB |
| Instalador até 200 MB | 93% | ~730 GB |
| Instalador até 100 MB | 78% | ~360 GB |
| Instalador até 50 MB | 57% (~9.400) | ~115 GB |
| **Proposta: sorteio de 3.500 até 50 MB, mais os ~600 de jogos** | ~4.100 | **~45 GB mais os de jogos (não medidos)** |

Instalador mediano de 31 MB e médio de 82 MB; 90% têm até 174 MB. Com 100 Mbit/s, a rodada leva de 3 a 5 horas, contando a extração.

**Protocolo, quando for retomada:**
- sorteio com semente fixa entre os pacotes do índice do winget, só a última versão e só instaladores de até 50 MB;
- conferir o `InstallerSha256` do manifesto antes de abrir;
- processar em lotes: baixar, abrir com o 7-Zip numa pasta própria, coletar as features e apagar, para o disco nunca guardar mais que alguns GB;
- manifesto com ID do pacote, versão, URL, SHA-256 e licença declarada;
- produto = ID do pacote, autor = publicador;
- o script segue o modelo de `tools/ml/baixar_amostra_thunderstore.py`;
- a avaliação é `cerberus-lab eval-game` com as três rodadas juntas.

**Gatilho para retomar:** o dono autoriza o download com internet boa.

## Conclusões

- **G1 em PE64 nativo fora de jogos está dentro de 0,1%** por arquivo (Windows 0,019%, aplicativos 0,076%). No agregado de 23.470 arquivos, o limite é 0,050%.
- **Em software ligado a jogos, o G1 falha o `GAME-01`.** São 5 FP em 1.654 arquivos, todos de um único produto (Heroic). Mesmo sem eles, 1.649 arquivos dão no máximo um limite de 0,18% por arquivo, e as categorias têm de 2 a 12 grupos, longe dos cerca de 3.000 grupos que um limite de 0,1% exige.
- **PyInstaller sem assinatura é a classe de FP a tratar** antes de o ML sair do shadow. Os caminhos são o roteador da H3, que reconhece o empacotador pelo DiE e trata o score do PE externo como pouco confiável, e a análise do conteúdo empacotado. Baixar o limiar não resolve: os scores passam de 0,99.
- **Rodada 2: o modelo .NET passa o `GAME-01` em mods.** São 3.175 pacotes independentes, 0 FP e limite de 0,094%. É o único domínio de software de jogos com volume suficiente. Mods nativos são raros (25 de 3.184 pacotes), e um deles é FP do G1; a categoria inteira, somando os domínios, falha por esse caso (0,149%).
- **Categorias de jogos nativos continuam insuficientes.** Launchers, jogos, anticheats, emuladores e engines têm de 2 a 14 grupos. Uma máquina e as releases oficiais não chegam a cerca de 3.000 produtos; isso pede outra fonte, não mais arquivos.
- **Fora das DLLs .NET, o ML continua em shadow**, sem efeito em veredito. O resultado não muda nenhuma avaliação entregue ao usuário.
- **As regras de produção ficam em 0 de 1.886.** O número sustenta o `DET-02` em software de jogos, mas com poucos grupos: 33 grupos dão limite de 8,7%.
- **Achado de cobertura, já corrigido:** diretórios de exceções e TLS inválidos derrubavam a estrutura de PEs legítimos de launchers. Como o leitor ignora essas tabelas, que não usa, os 6 casos foram recuperados. Os 7 parciais restantes passam do orçamento de parsing de 64 MiB, que é um limite deliberado.

## Limitações

- A rodada 2 só cobre mods do Thunderstore, quase todos BepInEx para Unity. Mods de outras plataformas e de jogos nativos não estão representados. Os termos do Thunderstore não foram verificados; os binários foram apagados e só o hash e as features ficam.
- Uma máquina e uma rodada para as categorias de jogos nativos. As categorias de jogo têm poucos grupos independentes. Volume suficiente pede mais produtos, não mais arquivos do mesmo produto.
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
# rodada 2:
python -I tools/ml/baixar_amostra_thunderstore.py corpus/local/benign_thunderstore --n 6000
uv run cerberus-lab collect-benign --source mod=../corpus/local/benign_thunderstore@2 --out-dir ../corpus/local/benign_game01 --workers 6
uv run cerberus-lab eval-game --benign-dir ../corpus/local/benign_gaming --benign-dir ../corpus/local/benign_game01
uv run python ../tools/ml/sensibilidade_game01.py   # sensibilidade (OSS-01)
cd ..
cerberus eval corpus/local/manifest_exp09.json --out corpus/local/runs_exp09 --hashes <lista vazia> --rules rules/cerberus-base.yar
```

Saída: `lab/artifacts/external/benign_eval.json`, `lab/artifacts/game01_eval.json` e o MLflow `cerberus-lab-benign`. Os caminhos e os vetores ficam fora do git.

## Critério

`GAME-01` em [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md).
