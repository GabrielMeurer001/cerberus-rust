# Avisos de terceiros

O binário do Cerberus inclui código de terceiros com licenças próprias. Este arquivo acompanha toda distribuição (GitHub Releases) e reproduz os avisos que essas licenças exigem. As dependências em Rust sob MIT, Apache-2.0 ou BSD aparecem no SBOM de cada release; abaixo ficam as que pedem texto específico.

## UnRAR

O Cerberus usa o código-fonte do UnRAR 7.1, de Alexander L. Roshal, para extrair arquivos RAR (crate `unrar_sys` 0.5.8, com 4 patches dos mantenedores da crate). O uso se limita a ler arquivos RAR. O Cerberus não cria arquivos RAR nem implementa o algoritmo de compressão.

Texto exigido pela licença do UnRAR, reproduzido na íntegra:

> UnRAR source code may be used in any software to handle RAR archives without limitations free of charge, but cannot be used to develop RAR (WinRAR) compatible archiver and to re-create RAR compression algorithm, which is proprietary. Distribution of modified UnRAR source code in separate form or as a part of other software is permitted, provided that full text of this paragraph, starting from "UnRAR source code" words, is included in license, or in documentation if license is not available, and in source code comments of resulting package.

Licença completa do UnRAR: `vendor/unrar/license.txt` no pacote `unrar_sys` 0.5.8 em crates.io. Quem redistribui o binário do Cerberus também fica sujeito a esses termos.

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
