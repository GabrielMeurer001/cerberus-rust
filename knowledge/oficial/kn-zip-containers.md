---
id: kn-zip-containers
title: Contêineres ZIP, entradas repetidas e limites de expansão
topic: formats
layer: official
source: Cerberus · Referência Técnica
version: 1.0
license: CC-BY-4.0
updated: 2026-11-18
summary: Detalha como o scanner enumera arquivos compactados em memória e evita bombas de descompressão ou entradas ocultas.
keywords: zip, compactado, bomba, zip bomb, criptografado, encrypted, aninhado, repetido, conteiner
---

O Cerberus lê o diretório central do ZIP em memória sem extrair arquivos no disco, evitando gravações acidentais ou travessia de caminhos (../).

Arquivos ZIP maliciosos podem conter nomes repetidos no diretório central para enganar extratores comuns, entradas criptografadas ou bombas de zeros com taxa de compressão extrema.

Quando um limite de profundidade, quantidade de entradas ou bytes expandidos é atingido, o item afetado recebe status de orçamento excedido e o contêiner pai marca leitura parcial.
