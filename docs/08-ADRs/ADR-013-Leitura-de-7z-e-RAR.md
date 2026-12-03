---
id: ADR-013
title: Leitura de 7z e RAR no worker
status: provisorio
owner: deteccao
updated: 2026-11-18
---

# Leitura de 7z e RAR no worker

[Registro](Registro.md) · [Plano](../07-Planejamento/Plano-7z-RAR.md) · [ADR-009](ADR-009-Contencao-do-Worker.md) · [ADR-004](ADR-004-Evidencia-e-Cobertura.md) · [EXP-05](../09-Experimentos/Corpus-de-Mods.md)

**Contexto.** No corpus de mods, 25 instaladores 7z e 11 RAR do Nexus ficavam como formato não reconhecido, sem o conteúdo examinado. O [plano](../07-Planejamento/Plano-7z-RAR.md) listou as opções. O mantenedor escolheu a D: extrair os dois formatos, aceitando a dependência `sevenz-rust2` e o UnRAR em C++.

**Decisão provisória.**

- **Contrato 0.7.0.** Formatos `seven_zip` e `rar`, detectados pela assinatura e conferidos contra a extensão.
- **Mesma lógica de contêiner.** As entradas de ZIP, 7z e RAR passam por um único caminho (`parsers::add_entry`): mesmos IDs `pai/N`, aviso de nome repetido, orçamento de profundidade, entradas e expansão, e análise recursiva.
- **7z.** `sevenz-rust2` 0.25 (Apache-2.0, Rust puro) lê da memória. O dicionário do LZMA fica limitado a um quarto da memória do worker. Cada entrada é lida até o limite mais um byte, e a que passa do limite vira `budget_exceeded` sem alocar além dele. Ao esgotar entradas ou expansão a leitura para em vez de pular, porque em bloco sólido pular ainda descomprime. Senha não é tentada: o arquivo cifrado fica `encrypted`.
- **RAR.** O crate `unrar` 0.5.8 (MIT/Apache-2.0) compila o código C++ do UnRAR com o MSVC.
  - O UnRAR só abre arquivo pelo caminho. A camada de parsers recebe as entradas por uma interface (`RarExtractor`), implementada na orquestração (`crate::rar`), e continua sem acesso a disco.
  - No worker, os bytes vão para um arquivo temporário na **pasta privada do AppContainer** (`...\Packages\Cerberus.ParserWorker\AC\Temp`). O núcleo obtém o caminho com `GetAppContainerFolderPath` e o envia no pedido. O arquivo é apagado ao terminar, inclusive em erro.
  - O conteúdo extraído vai só para a memória. Entrada cifrada, dividida em volumes ou com tamanho declarado acima do limite não é descomprimida.
  - Sem o extrator (fora do worker e dos testes), o RAR vira lacuna explícita.
- **Fronteira.**
  - O worker continua em LPAC (ADR-009). Ele não lê nem escreve nos arquivos do usuário (`T-WRK-03` segue valendo) e só escreve na pasta do próprio contêiner.
  - O UnRAR roda dentro do worker; um defeito de memória nele fica contido pelo AppContainer, pelo Job Object e pelo prazo.

**Alternativas.**
- **Leitor próprio de RAR 5 só de cabeçalhos:** sem código C++, mas sem conteúdo.
- **Extrair no núcleo:** tiraria o UnRAR do isolamento, o que o ADR-009 proíbe.
- **Pasta temporária do usuário liberada ao worker:** abriria a fronteira do LPAC.

**Riscos aceitos.**
- **Código C++ de terceiros no worker.** Contido, mas fora do libFuzzer, porque o alvo de fuzzing roda sem o extrator; aqui ele só passa pelas 1.000 mutações do `T-FUZ-01`. O libFuzzer do 7z também ficou BLOCKED (DLL do `sevenz-rust2`, ver [EXP-03](../09-Experimentos/Fuzzing.md)).
- **Licença do UnRAR** (revisada em 2026-11-18, ver abaixo).
- **Tempo.** Em 7z sólido, a descompressão de dados pulados conta só no prazo do worker, não no orçamento de expansão.
- **Sem RAR 4 nos testes.** Os testes montam RAR 5 sintético sem compressão; RAR 4 e RAR comprimido só são exercitados com o corpus de mods.

**Revisão da licença (2026-11-18).** Fonte: `vendor/unrar/license.txt` e `acknow.txt` do `unrar_sys` 0.5.8, que traz o UnRAR 7.1 (2024) com 4 patches dos mantenedores da crate, ou seja, código modificado.

- **Uso:** permitido para tratar arquivos RAR, sem custo. A licença proíbe usar o código para criar um compactador compatível com RAR ou recriar o algoritmo de compressão. O Cerberus só extrai.
- **Distribuição:** o código modificado pode ir dentro de outro software se o parágrafo 2 da licença for reproduzido na íntegra na licença ou na documentação e nos comentários do código. Feito em [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md) e no cabeçalho de `src/rar.rs`.
- **CRC32 da Intel (BSD), dentro do UnRAR:** binário exige reproduzir o aviso de copyright, as condições e a isenção, o que também está em `THIRD_PARTY_NOTICES.md`.
- **Compatibilidade:** a licença do UnRAR não é livre (restringe o uso), mas não contamina o código MIT/Apache do Cerberus. O binário passa a carregar os dois conjuntos de termos, e quem redistribui fica sujeito aos do UnRAR.

**Obrigações por release (F5):**
1. Anexar `THIRD_PARTY_NOTICES.md` ao lado do binário.
2. Declarar no SBOM o UnRAR com licença própria (`LicenseRef-UnRAR`), porque o `unrar_sys` aparece só como MIT/Apache.
3. Conferir a versão do UnRAR e os avisos de segurança dele antes de publicar. O Cerberus nunca extrai para disco (só para memória, na pasta privada do contêiner), o que neutraliza falhas de travessia de caminho na extração, mas não falhas de memória no descompressor.

**Verificação.**
- `T-SZ-01`: 7z com PE e texto, dentro de ZIP, acima do orçamento de bytes e de entradas, truncado, com nome repetido e pelo worker.
- `T-RAR-01`: RAR com PE e texto, dentro de ZIP, com nome repetido, acima do orçamento, com CRC errado, truncado, sem extrator e pelo worker em LPAC, além do rascunho apagado.
- Fuzzing do `parse_object` com semente 7z, e reavaliação do corpus de mods no [EXP-05](../09-Experimentos/Corpus-de-Mods.md).

**Reavaliação.** Ao revisar a licença para lançamento, se aparecer RAR 4 ou multivolume relevante no corpus, ou se surgir leitor de RAR em Rust puro maduro.
