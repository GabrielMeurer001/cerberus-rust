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

**Corpus.** 2.358 arquivos distintos já instalados ou baixados na máquina do dono, registrados sem cópia com `cerberus corpus init <pasta> --label benign --origin <origem>`. O manifesto fica em `corpus/local/`, fora do git, porque aponta para caminhos pessoais.

| Origem | Arquivos | Conteúdo |
| --- | --- | --- |
| Downloads do Vortex (Nexus Mods) | 347 | 311 ZIP, 25 7z, 11 RAR |
| Staging do Vortex, Cyberpunk 2077 | 1.952 | scripts `.reds`, `.lua`, `.yaml`, pacotes `.archive`, DLLs de frameworks |
| Staging do Vortex, Dragon Age Inquisition | 54 | Frosty Mod Manager: 46 DLLs, 6 EXEs |
| Staging do Vortex, Baldur's Gate 3 | 3 | script extender |
| Mods do Minecraft (Modrinth) | 2 | JARs do Fabric |

**Rótulo.** "Benigno" vem da origem: arquivos publicados no Nexus Mods ou Modrinth, que passam por varredura antivírus na publicação, e usados pelo dono sem incidente. Não é um rótulo independente verificado arquivo a arquivo.

## Resultado

| Rodada | Falsos positivos | Observação |
| --- | --- | --- |
| Primeira | 1 de 2.358 | CRB-0009 em `FrostySdk.dll`, assembly .NET x64. Assemblies .NET x64 não têm imports nativos por desenho e guardam recursos comprimidos na seção `.text`, então "entropia alta e quase sem imports" não distingue nada neles. |
| Atual | **0 de 2.358** | CRB-0009 passa a exigir diretório CLR vazio. O caso virou o negativo nomeado `assembly-dotnet-com-recursos-comprimidos` no `T-YARA-03`. `cerberus eval compare` entre as rodadas: só C-LOC-2305 mudou, de suspeito para inconclusivo, sem regressão. |

Com a lista de hashes vazia e as regras (plano mínimo completo), a rodada atual teve 375 "ausência de evidências detectadas" (312 ZIP e 63 PE, leitura completa), 1.981 inconclusivos por formato não reconhecido e 2 ZIP com leitura parcial. Custo: p50 de 42,1 ms e p95 de 62,1 ms por arquivo, pico de 165 MiB, 1,8 minuto no total.

A mesma regra foi repetida no System32 do EXP-04 (4.843 arquivos): continuam 0 falsos positivos e a mesma distribuição (4.522 ausência de evidências, 319 formato não reconhecido, 2 leitura parcial).

**Intervalo.** Limite superior unilateral exato de 95% com zero ocorrências:

| Estrato | Benignos | Limite superior |
| --- | --- | --- |
| Mods de terceiros | 2.358 | 0,127% |
| Windows (EXP-04) | 4.843 | 0,062% |
| Total | 7.201 | 0,042% |

O total passa do limite provisório de 0,1% do `DET-02`, mas o estrato de mods sozinho não: precisa de cerca de 3.000 benignos de mods para chegar a 0,1% com zero ocorrências.

## Limites

- **Cobertura baixa por formato.** 7z e RAR não são abertos, e scripts e pacotes `.archive` não têm leitor estrutural; esses arquivos só passam pelas regras de texto. Os 36 instaladores 7z e RAR do Nexus não tiveram o conteúdo inspecionado.
- **Rótulo por origem.** Um mod malicioso que escapou da moderação do Nexus seria contado como falso positivo; nenhum alerta apareceu, então isso não afetou a contagem.
- **Correlação.** Os 1.952 arquivos do Cyberpunk vêm de poucos frameworks (Cyber Engine Tweaks, redscript, ArchiveXL); arquivos do mesmo projeto não são independentes.
- **Evasão aceita.** Um PE nativo que preencha o diretório CLR escapa da CRB-0009. A regra é um sinal suspeito, não uma barreira; a verificação de assinatura e a leitura de metadados .NET ficam como pendência.
