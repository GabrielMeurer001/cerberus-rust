---
id: kn-mods-fp
title: Por que mods e launchers geram falsos positivos
topic: false-positives
layer: official
source: Cerberus · Ecossistema Gamer
version: 1.0
license: CC-BY-4.0
updated: 2026-11-18
summary: Mostra por que bibliotecas legítimas de jogos, shaders e injetores de mod compartilham características com ferramentas suspeitas.
keywords: mod, mods, jogo, shader, launcher, falso positivo, false positive, assinatura, dll, orbit, aurora
---

Mods de jogos, overlays e loaders de shaders frequentemente carregam DLLs próprias, interceptam chamadas gráficas ou vêm sem assinatura digital paga de desenvolvedor.

Heurísticas genéricas costumam marcar ausência de assinatura ou empacotamento como suspeitos. No Cerberus, esses sinais são tratados como contexto — nunca como prova definitiva de ameaça por si só.

Quando houver revisão conhecida para uma amostra de distribuidor, o inspetor exibe a explicação alternativa e o caminho para conferir a origem.
