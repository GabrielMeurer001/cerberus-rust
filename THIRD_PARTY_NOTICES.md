# Avisos de terceiros

O binário do Cerberus inclui código de terceiros com licenças próprias. Este arquivo acompanha toda distribuição (GitHub Releases) e reproduz os avisos que essas licenças exigem. As dependências em Rust sob MIT, Apache-2.0 ou BSD aparecem no SBOM de cada release; abaixo ficam as que pedem texto específico.

## UnRAR

O Cerberus usa o código-fonte do UnRAR 7.1, de Alexander L. Roshal, para extrair arquivos RAR (crate `unrar_sys` 0.5.8, com 4 patches dos mantenedores da crate). O uso se limita a ler arquivos RAR. O Cerberus não cria arquivos RAR nem implementa o algoritmo de compressão.

Texto exigido pela licença do UnRAR, reproduzido na íntegra:

> UnRAR source code may be used in any software to handle RAR archives without limitations free of charge, but cannot be used to develop RAR (WinRAR) compatible archiver and to re-create RAR compression algorithm, which is proprietary. Distribution of modified UnRAR source code in separate form or as a part of other software is permitted, provided that full text of this paragraph, starting from "UnRAR source code" words, is included in license, or in documentation if license is not available, and in source code comments of resulting package.

Licença completa do UnRAR: `vendor/unrar/license.txt` no pacote `unrar_sys` 0.5.8 em crates.io. Quem redistribui o binário do Cerberus também fica sujeito a esses termos.

## sevenz-rust2 (cópia em `fuzz/vendor/`)

`fuzz/vendor/sevenz-rust2/` é uma cópia do `sevenz-rust2` 0.25.0 de crates.io (mesma versão e checksum do `Cargo.lock`), de [hasenbanck/sevenz-rust2](https://github.com/hasenbanck/sevenz-rust2), sob a Apache License 2.0 (texto em `fuzz/vendor/sevenz-rust2/LICENSE`). Única modificação: `crate-type = ["rlib"]` no `Cargo.toml`, sem `cdylib`, para o alvo de fuzzing ligar com o libFuzzer no Windows; o aviso da mudança está no topo desse arquivo. A cópia só entra no crate de fuzzing, que não é distribuído; o binário do Cerberus usa a crate publicada.

## CRC32 Slicing-by-8 (Intel), dentro do UnRAR

> Copyright (c) 2004-2006 Intel Corporation.
> All Rights Reserved
>
> Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
>
> Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
>
> Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

O UnRAR também credita código em domínio público (PPMII de Dmitry Shkarin, rangecoder de Dmitry Subbotin, AES de Szymon Stefanek e SHA-1 de Steve Reid) e o BLAKE2sp; esses não pedem aviso.

## pefile (tabela de ordinais)

`src/parsers/pe_ordinals.rs` foi gerado a partir do módulo `ordlookup` do pefile 2024.8.26 por `tools/ml/gerar_ordinais.py`. O extrator de features em `src/parsers/pe_features.rs` reproduz o comportamento do pefile e do extrator EMBER2024 descrito abaixo.

> The MIT License (MIT)
>
> Copyright (c) 2004-2024 Ero Carrera
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## Validador de esquemas do Studio

O validador de contratos do frontend `@cfworker/json-schema` 4.1.1 é distribuído sob a [licença MIT](frontend/public/licenses/cfworker-json-schema.txt), incluída também no build do Studio.

## EMBER2024 (layout de features)

O vetor de `src/parsers/pe_features.rs` segue o formato "EMBER feature version 3" do `src/thrember/features.py` do repositório [FutureComputing4AI/EMBER2024](https://github.com/FutureComputing4AI/EMBER2024), sob a Apache License 2.0. O Cerberus reimplementa o formato em Rust; nenhum arquivo do repositório é copiado.
