---
id: ADR-023
title: Dado sem código reconhecido pelo conteúdo
status: provisorio
owner: arquitetura
updated: 2026-11-20
---

# Dado sem código reconhecido pelo conteúdo

[Registro](Registro.md) · [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md) · [ADR-004](ADR-004-Evidencia-e-Cobertura.md) · [ADR-013](ADR-013-Leitura-de-7z-e-RAR.md) · [Contratos](../03-Arquitetura/Contratos.md) · [Corpus de mods](../09-Experimentos/Corpus-de-Mods.md)

**Estado.** Decisão provisória, pedida pelo mantenedor em 20/11/2026 ("reconhecer como dado"). Implementada em `src/parsers/mod.rs` (`data_kind`) e no contrato 0.12.0 (`Format::Data`). Coberta por `T-DATA-01`.

**Contexto.** Pastas de jogos e mods Unity têm dezenas de `.bundle`, `.unity3d`, `catalog.json`, imagens e áudio. Esses arquivos já passavam inteiros pelo hash e pelo YARA, mas sem leitor estrutural recebiam `read_status: unsupported`, e a política transformava isso em "inconclusiva". Numa pasta Unity real, 72% dos objetos apareciam como "Formato não suportado", o que esconde o que de fato precisa de atenção.

**Decisão.**
1. **Lista fechada, pelo conteúdo.** `data_kind` reconhece pelos bytes iniciais: Unity AssetBundle (`UnityFS`, `UnityWeb`, `UnityRaw`), PNG, JPEG, GIF, WebP, WAV, Ogg, FLAC, MP4/MOV (`ftyp`), WebM/MKV, fontes OpenType/WOFF e JSON quando o documento inteiro é JSON válido. A extensão nunca decide: um PE renomeado para `.bundle` continua PE, e a divergência entre extensão e conteúdo continua virando observação.
2. **Leitura completa, mesma política.** Dado reconhecido vira `format: data` com `read_status: complete` e uma observação com o tipo identificado. A política ([ADR-004](ADR-004-Evidencia-e-Cobertura.md)) não muda: sem indicador e com o plano mínimo (hash e YARA) aplicado, o resultado é "sem evidência"; hash malicioso ou regra maliciosa continuam acusando. `POLICY_VERSION` fica em 0.7.0.
3. **O que fica de fora.** Texto puro e scripts (`.ps1`, `.bat`, `.js`), PDF e documentos Office/OLE podem carregar código e seguem `unsupported`. Arquivo acima do orçamento de leitura (64 MiB) continua parcial: o YARA não leu tudo.

**Alternativas.**
- *Só trocar o rótulo.* Rejeitada pelo mantenedor: manteria "inconclusiva" em arquivos que já foram lidos por inteiro.
- *Abrir os bundles Unity como contêiner.* Adiada: o conteúdo é asset serializado; o ganho de detecção não paga um leitor novo na fronteira de confiança.
- *Decidir pela extensão.* Rejeitada: trivial de forjar.

**Consequências.** O contrato sobe para 0.12.0 (variante nova em `format`; leitores 0.x continuam aceitos pela major). Arquivos de dado limpos passam de "inconclusiva" para "sem evidência". Um poliglota (imagem com carga anexada) é marcado como dado: o YARA lê os bytes inteiros, mas nenhum leitor interpreta a carga; quem a extrairia é um executável, que é lido como PE.

**Medição (20/11/2026).** `cerberus eval` no corpus local de mods (3.157 pacotes, 468.572 objetos), com as regras base e a lista de hashes vazia do desktop, binário antes e depois, comparado com `eval compare`: 3.157/3.157 casos batem com o esperado nos dois; objetos com leitura completa de 0,5% para 44,9%; lacunas −44,6%; 33 pacotes passam de inconclusivo para sem evidência e nenhuma outra avaliação muda (nenhuma ameaça ou suspeito novo, falsos positivos 2 → 2); p95 dentro da oscilação entre rodadas (+1,6%).

**Reavaliação.** Se aparecer formato de dado que carregue código em mods (por exemplo, scripts embutidos em bundles de algum loader), se um poliglota real for encontrado, ou se o corpus mostrar outro formato de dado frequente fora da lista.
