---
id: EXP-09
title: Cerberus Gaming Benchmark
status: planejado
owner: deteccao
updated: 2026-11-19
---

# Cerberus Gaming Benchmark

[Modelos especializados](../02-Pesquisa/Modelos-Especializados.md) · [EXP-05](Corpus-de-Mods.md) · [EXP-06](Paridade-de-Features.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

**Pergunta.** Qual é a taxa de falsos positivos de cada detector (regras, ML, DiE, capa, Structure, fusão) em software legítimo ligado a jogos, por categoria, com limite estatístico declarado?

**Por que.** O corpus atual tem cerca de 8 mil benignos de uma máquina (System32 e mods), com rótulo por origem. Isso sustentou o `DET-02` provisório, mas não cobre launchers, anticheats, instaladores de jogos e executáveis protegidos, justamente os que se parecem com malware.

## Categorias

Jogos, launchers, anticheats, instaladores, engines e runtimes, DLLs, executáveis empacotados (UPX e similares legítimos), software protegido e mods. Cada item recebe categoria, produto, versão, fonte, data de coleta e licença da fonte.

## Fontes e restrições

| Fonte | Uso permitido | Restrição |
| --- | --- | --- |
| Instalações próprias do mantenedor (Steam, GOG, Epic, itch.io) | extrair features e metadados localmente | o acordo do Steam proíbe engenharia reversa e redistribuição; nada é publicado nem copiado; termos de GOG e itch.io não verificados |
| Manifestos do winget (MIT) | URL e SHA-256 do instalador oficial; baixar, extrair features e apagar | cada programa tem licença própria: guardar hash e features, nunca o binário |
| Thunderstore | API pública de pacotes; mods BepInEx (.NET) | termos não verificados |
| Modrinth | avaliação, como no EXP-05 | **os termos proíbem usar os dados para treinar IA**: nunca entra em treino; uso em benchmark precisa de revisão |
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

## Critério

`GAME-01` em [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md). O EXP-09 está planejado e sem execução.
