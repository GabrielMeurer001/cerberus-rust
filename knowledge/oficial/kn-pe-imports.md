---
id: kn-pe-imports
title: Leitura estática de arquivos PE (.exe e .dll)
topic: formats
layer: official
source: Cerberus · Referência Técnica
version: 1.0
license: CC-BY-4.0 / PE-COFF Microsoft
updated: 2026-11-18
summary: Explica o que cabeçalhos, seções, tabela de imports e tabela de certificados revelam sem rodar o programa.
keywords: pe, exe, dll, import, imports, secao, secoes, cabecalho, certificado, binario
---

Executáveis do Windows (PE/COFF) começam com assinatura MZ e cabeçalho PE. A análise estática lê seções (.text, .rdata, .rsrc) e bibliotecas importadas (DLLs e funções) tratando tudo como dados inertes.

Seções com dados declarados além do fim do arquivo, nomes incomuns ou excesso de imports acima do orçamento geram lacunas explícitas de leitura parcial em vez de falhas silenciosas.

A presença da tabela de certificados indica que há dados de assinatura no arquivo, mas não valida a confiança criptográfica sem verificação na política do Windows.
