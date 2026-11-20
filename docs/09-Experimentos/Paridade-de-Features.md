---
id: EXP-06
title: Paridade do vetor EMBER v3 em Rust
status: vigente
owner: deteccao
updated: 2026-11-18
---

# Paridade do vetor EMBER v3 em Rust

[ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md) · [Catálogo de testes](../06-Qualidade/Catalogo-de-Testes.md) · [Roadmap](../07-Planejamento/Roadmap.md)

**Pergunta.** O extrator em Rust (`src/parsers/pe_features.rs`) gera, para o mesmo PE, o mesmo vetor que o extrator oficial do EMBER2024? O treino vai usar os vetores publicados pelo EMBER2024, e o produto vai usar o vetor Rust. Se os dois divergirem, o modelo recebe no produto entradas diferentes das que viu no treino.

**Método.**

1. `tools/ml/paridade_features.py` roda o `features.py` oficial no commit `0ef753e` do repositório EMBER2024, num venv isolado. As versões do ambiente estão em `tools/ml/manifesto_ember2024.json`.
2. A saída é um JSONL com um vetor por arquivo, em `corpus/local/` (fora do git, porque guarda caminhos pessoais).
3. `T-FEAT-04` compara coluna a coluna, com tolerância relativa de 1e-5, ignorando as 174 colunas declaradas em `MISSING`.

**Corpus.** 2.044 PEs benignos desta máquina, só lidos e nunca executados: 1.069 x64, 974 x86 e 1 ARM64.

| Origem | Arquivos |
| --- | --- |
| `System32` e `Git/usr/bin` | 400 |
| `SysWOW64` | 250 |
| `System32/drivers` | 250 |
| `Program Files` | 250 |
| `Program Files (x86)` | 249 |
| `Microsoft.NET` | 250 |
| Mods do Vortex (Frosty, RED4ext, CET e outros), jogos da Steam e da Epic | 395 |

**Resultado.** Os 2.044 arquivos batem em todas as 2.394 colunas reproduzidas.

Três ajustes foram necessários até chegar lá:

- **Soma em float32.** `np.sum` soma o array inteiro por pares, e não "primeiro elemento mais o resto". Com a soma errada, um bloco de entropia caía no bin vizinho (1 arquivo em 400). Medido contra o NumPy 2.5.5: o resultado é idêntico bit a bit até 128 elementos.
- **Limites de exports do pefile.** Até 8.192 entradas com nome, e corte quando o par (nome, endereço) se repete mais de 10 vezes. Sem esses cortes, três DLLs com mais de 8 mil exports (Qt e Intel SVML) divergiam.
- **Tamanho do grupo `section`.** São 224 colunas, não 274. Erro de conta, pego porque a dimensão não bateu com a do oráculo.

**Limites.**

- Todos os arquivos são benignos. O EMBER2024 não distribui binários, então não há como medir a paridade em malware malformado. `T-FEAT-05` cobre só a parte de não derrubar o processo.
- `has_relocs` é aproximado pelo primeiro bloco de relocação legível e bateu em toda a amostra. Fica registrado como atalho no código.
- Arquivos acima de 64 MiB ficaram fora da amostra, por limite do script.

**Decisão.** A paridade da primeira fatia da P1 passa. O próximo passo é baixar o EMBER2024 Win64 (cerca de 7 GB compactados), conferir os hashes do manifesto e treinar o baseline LightGBM só nas colunas reproduzidas.
