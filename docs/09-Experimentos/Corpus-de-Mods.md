---
id: EXP-05
title: Corpus local de mods e falsos positivos
status: vigente
owner: deteccao
updated: 2026-11-18
---

# Corpus local de mods e falsos positivos

[EXP-04](Pacote-de-Regras.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md) · [Catálogo de testes](../06-Qualidade/Catalogo-de-Testes.md) · [ADR-008](../08-ADRs/ADR-008-Ledger-de-Avaliacao.md)

**Pergunta.** O pacote `cerberus-base` mantém zero falso positivo em mods reais de terceiros, que o corpus do Windows do EXP-04 não cobre?

**Corpus.** 3.157 arquivos distintos registrados com `cerberus corpus init <pasta> --label benign --origin <origem>`. São 2.358 já instalados ou baixados na máquina do dono, registrados sem cópia, e 799 pacotes baixados das APIs públicas do Thunderstore e do Modrinth. O manifesto e os downloads ficam em `corpus/local/`, fora do git, porque apontam para caminhos pessoais e redistribuem arquivos de terceiros.

| Origem | Arquivos | Conteúdo |
| --- | --- | --- |
| Downloads do Vortex (Nexus Mods) | 347 | 311 ZIP, 25 7z, 11 RAR |
| Staging do Vortex, Cyberpunk 2077 | 1.952 | scripts `.reds`, `.lua`, `.yaml`, pacotes `.archive`, DLLs de frameworks |
| Staging do Vortex, Dragon Age Inquisition | 54 | Frosty Mod Manager: 46 DLLs, 6 EXEs |
| Staging do Vortex, Baldur's Gate 3 | 3 | script extender |
| Mods do Minecraft (Modrinth) | 2 | JARs do Fabric |
| Thunderstore, comunidades REPO e Valheim | 399 | ZIPs de BepInEx com DLLs, ferramentas e instaladores |
| Modrinth, mods mais baixados | 400 | JARs, com SHA-512 conferido contra a API |

**Rótulo.** "Benigno" vem da origem, não de verificação arquivo a arquivo. Os arquivos locais foram publicados no Nexus Mods ou no Modrinth e usados pelo dono sem incidente. Os baixados seguem um critério fixado antes da coleta: os pacotes mais baixados, criados antes de 2026-05-18 (seis meses antes), ainda publicados e não depreciados. Malware que passa pela moderação costuma ser removido em dias, então sobreviver seis meses com muitos downloads é um sinal independente do Cerberus. O script de coleta ([baixar_corpus_mods.py](../../tools/baixar_corpus_mods.py), `python -I tools/baixar_corpus_mods.py corpus/local/download`) usa só as APIs públicas, com User-Agent genérico, e nunca extrai nem executa os arquivos.

## Resultado

| Rodada | Falsos positivos | Observação |
| --- | --- | --- |
| Primeira | 1 de 2.358 | CRB-0009 em `FrostySdk.dll`, assembly .NET x64. Assemblies .NET x64 não têm imports nativos por desenho e guardam recursos comprimidos na seção `.text`, então "entropia alta e quase sem imports" não distingue nada neles. |
| Segunda, 2.358 locais | **0 de 2.358** | CRB-0009 passa a exigir diretório CLR vazio. O caso virou o negativo nomeado `assembly-dotnet-com-recursos-comprimidos` no `T-YARA-03`. `cerberus eval compare` entre as rodadas: só C-LOC-2305 mudou, de suspeito para inconclusivo, sem regressão. |
| Atual, 3.157 com downloads | **0 ameaças, 1 suspeito** | CRB-0003 no MSI do Gale Mod Manager (Thunderstore, C-LOC-2454). O MSI do Tauri traz uma ação que roda PowerShell para baixar o instalador do WebView2 da Microsoft e executá-lo. A regra viu um comportamento que de fato existe; a intenção é benigna. A regra fica como está, porque MSI que baixa e executa é um vetor real de entrega de malware. É o caso que o veredito "suspeito" existe para cobrir. |

Com a lista de hashes vazia e as regras (plano mínimo completo), a rodada atual teve 1.163 "ausência de evidências detectadas" (1.100 ZIP e 63 PE, leitura completa), 1.981 inconclusivos por formato não reconhecido, 12 ZIP com leitura parcial e o suspeito acima. Custo: p50 de 42,1 ms e p95 de 125,2 ms por arquivo (os ZIPs baixados são maiores), pico de 166 MiB, 3,1 minutos no total.

A mesma regra foi repetida no System32 do EXP-04 (4.843 arquivos): continuam 0 falsos positivos e a mesma distribuição (4.522 ausência de evidências, 319 formato não reconhecido, 2 leitura parcial).

**Intervalo.** Limite superior unilateral exato de 95%. O `DET-02` julga alertas fortes (ameaça) e pede suspeitos em separado.

| Estrato | Benignos | Ameaças | Limite superior | Suspeitos | Limite superior |
| --- | --- | --- | --- | --- | --- |
| Mods de terceiros | 3.157 | 0 | 0,095% | 1 | 0,150% |
| Windows (EXP-04) | 4.843 | 0 | 0,062% | 0 | 0,062% |
| Total | 8.000 | 0 | 0,037% | 1 | 0,059% |

Os dois estratos ficam abaixo do limite provisório de 0,1% para alerta forte.

## Limites

- **Cobertura por formato.** Scripts e pacotes `.archive` não têm leitor estrutural e só passam pelas regras de texto. Desde o [ADR-013](../08-ADRs/ADR-013-Leitura-de-7z-e-RAR.md), os instaladores 7z e RAR do Nexus são abertos: na rodada de 2026-11-18, 22 arquivos 7z e 12 RAR foram lidos por completo, todos com ausência de evidências. Os falsos positivos não mudaram (o único continua sendo o MSI do Gale), e o `eval compare` não acusou regressão: p50 de +13,0% e p95 de +11,9%, porque esses arquivos agora são descomprimidos.
- **Rótulo por origem.** Um mod malicioso que escapou da moderação seria contado como falso positivo. O único alerta foi examinado à mão e é benigno.
- **Correlação.** Os 1.952 arquivos do Cyberpunk vêm de poucos frameworks (Cyber Engine Tweaks, redscript, ArchiveXL); arquivos do mesmo projeto não são independentes. Os 799 pacotes baixados são de autores diferentes e reduzem esse peso.
- **Membros de ZIP sem leitor.** Dentro dos ZIPs, recursos, imagens e MSIs não têm leitor estrutural (465 mil lacunas registradas); só passam pelas regras de conteúdo.
- **Evasão aceita.** Um PE nativo que preencha o diretório CLR escapa da CRB-0009. A regra é um sinal suspeito, não uma barreira; a verificação de assinatura e a leitura de metadados .NET ficam como pendência.
