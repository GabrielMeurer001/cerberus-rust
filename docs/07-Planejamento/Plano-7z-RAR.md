---
id: PLANO-7Z-RAR
title: Plano de leitura de 7z e RAR
status: vigente
owner: deteccao
updated: 2026-11-18
---

# Plano de leitura de 7z e RAR

[Roadmap](Roadmap.md) · [EXP-05](../09-Experimentos/Corpus-de-Mods.md) · [ADR-004](../08-ADRs/ADR-004-Evidencia-e-Cobertura.md) · [ADR-009](../08-ADRs/ADR-009-Contencao-do-Worker.md) · [Política de PR](../governance/PR_REVIEW_POLICY.md)

## Problema

No corpus de mods ([EXP-05](../09-Experimentos/Corpus-de-Mods.md)), 25 instaladores 7z e 11 RAR baixados do Nexus saíram como formato não reconhecido. As regras de texto passam pelos bytes crus, mas o conteúdo comprimido não é examinado, e a política mantém esses arquivos inconclusivos. É o formato mais comum de mod depois do ZIP.

## Restrições que decidem o desenho

- **7z.**
  - O índice (lista de arquivos) costuma vir comprimido com LZMA (`kEncodedHeader`); sem descompressor, nem a lista sai.
  - Entradas usam LZMA/LZMA2, às vezes com filtros BCJ e em blocos "sólidos" (vários arquivos num fluxo só).
- **RAR 5.**
  - Os cabeçalhos de arquivo não são comprimidos, salvo com cifragem de cabeçalhos; dá para listar nomes, tamanhos e CRC com um leitor próprio, como já fazemos no ZIP.
  - Descomprimir exige o algoritmo do RAR. A implementação madura é o código do UnRAR (C++), cuja licença permite extrair e proíbe recriar o compressor. RAR 4 tem cabeçalhos diferentes e ainda aparece em mods antigos.
- **Fronteira.** Tudo roda no worker contido (ADR-009), com o mesmo orçamento de expansão, profundidade e entradas do ZIP. É mudança R3 (parser de entrada não confiável): exige fuzzing, limites e revisão.

## Opções

| Opção | 7z | RAR | Custo e risco |
| --- | --- | --- | --- |
| A. Só reconhecer | formato `7z`, lacuna "conteúdo não extraído" | formato `rar`, idem | Pequeno. Relatório mais claro, cobertura igual. |
| B. Listar sem extrair | exige LZMA para o índice | leitor próprio de RAR 5 | Médio. Nomes repetidos, caminhos e tamanhos declarados (sinais de instalador malicioso) sem conteúdo. |
| **C. Recomendada** | extrair com crate em Rust puro (`sevenz-rust2`, Apache-2.0) | listar com leitor próprio de RAR 5; conteúdo como lacuna | Médio a alto. O 7z ganha cobertura real; o RAR fica com listagem e lacuna explícita. |
| D. Extrair os dois | `sevenz-rust2` | `unrar` (bindings do UnRAR em C++) | Alto. Código C++ de terceiro dentro do worker e licença do UnRAR a revisar para distribuição. |

## Decisão (2026-11-18)

O mantenedor escolheu a opção D: `sevenz-rust2` para 7z e UnRAR em C++ para RAR, implementados conforme o [ADR-013](../08-ADRs/ADR-013-Leitura-de-7z-e-RAR.md).

## Recomendação original

Opção C, em fatias:

1. Contrato 0.7.0 com os formatos `seven_zip` e `rar`.
2. Leitor de RAR 5 só de cabeçalhos, com os testes do ZIP adaptados: nome repetido, profundidade e orçamento.
3. 7z via `sevenz-rust2`, com limite de expansão aplicado antes de alocar e bloco sólido contado por inteiro no orçamento.
4. Fuzzing dos dois alvos antes de ativar.
5. Reavaliação do corpus de mods.

O mantenedor precisa decidir:
- se aceita a dependência `sevenz-rust2`, auditando o código de descompressão em Rust puro;
- se o RAR fica só na listagem (opção C) ou se aceita o UnRAR em C++ e a licença dele (opção D).

**Critério de interrupção.** Se o crate de 7z não permitir limitar a expansão antes de alocar, ou falhar no fuzzing, a fatia volta para a opção B no 7z.
