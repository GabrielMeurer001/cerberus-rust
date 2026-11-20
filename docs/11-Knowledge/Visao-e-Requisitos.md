---
id: KN-VISAO
title: Cerberus Knowledge
status: provisorio
owner: arquitetura
updated: 2026-11-17
---

# Cerberus Knowledge

[Portal](../00-Inicio/Home.md) · [Arquitetura e dados](Arquitetura-e-Dados.md) · [Segurança e atualização](Seguranca-e-Atualizacao.md) · [Roadmap K0–K8](Roadmap.md) · [Aceite](Criterios-de-Aceite.md)

O Cerberus Knowledge é uma proposta de biblioteca local para explicar conceitos defensivos, prevenção, recuperação, segurança do Windows e, futuramente, resultados do scanner. A primeira versão proposta inclui uma coleção oficial em pt-BR e busca textual offline, com referências úteis mesmo em máquinas sem modelo ou GPU dedicada. Busca semântica, respostas com RAG (*retrieval-augmented generation*) e coleções extensíveis são incrementos avaliados separadamente.

A origem desta trilha é a proposta do mantenedor **Cerberus Knowledge — Planejamento do sistema de conhecimento, RAG e extensibilidade**, enviada em 17/11/2026. Os IDs `KN-F01` a `KN-F06`, `KN-AC01` a `KN-AC10` e `K0` a `K8` preservam a identificação da proposta. As escolhas de engine, runtime, formato e ordem fina permanecem provisórias. Esta trilha tem documentação e depende da consolidação do núcleo para implementação.

## Requisitos funcionais

| ID | Requisito | Verificação |
| --- | --- | --- |
| KN-F01 | Distribuir coleção inicial curada, versionada, pesquisável após instalação limpa offline. Começar por classes, famílias, técnicas, prevenção, recuperação e diagnósticos do Windows. | KN-AC01, KN-AC02 |
| KN-F02 | Oferecer pesquisa textual em português, trechos citáveis e filtros de fonte, tema e coleção sem LLM, conta ou rede. | KN-AC01, KN-AC08, KN-AC09 |
| KN-F03 | Gerar explicações locais opcionais sobre trechos recuperados, com versão das fontes e abstenção quando faltar suporte. | KN-AC02, KN-AC06, KN-AC08 |
| KN-F04 | Importar, organizar, selecionar, desativar, excluir e exportar coleções locais e pacotes autorizados. Usar Markdown e texto simples como fronteira inicial. Permitir escolher modelo local compatível quando houver geração. | KN-AC03, KN-AC05, KN-AC06, KN-AC07 |
| KN-F05 | Consultar somente fatos e achados autorizados de uma análise. Identificar assunto, sessão, origem, versão, momento e lacunas de cobertura. | KN-AC03, KN-AC10 |
| KN-F06 | Atualizar a base oficial independentemente do executável quando o contrato for compatível. Aceitar última versão íntegra offline sob política de validade explícita e preservar dados pessoais. | KN-AC04, KN-AC05, KN-AC07 |

## Requisitos não funcionais

| ID | Requisito | Verificação |
| --- | --- | --- |
| KN-N01 | Operação local por padrão, CPU como referência e disponibilidade de busca sem o runtime do modelo. | KN-AC01, KN-AC09 |
| KN-N02 | Acesso mínimo, autorização por consulta, consentimento por finalidade e minimização de dados. RAG sem ferramentas ou interface de ação. | KN-AC03, KN-AC06, KN-AC10 |
| KN-N03 | Procedência, licença, versão e validade auditáveis. Conteúdo recuperado e saída gerada passam por limites e validação. | KN-AC02, KN-AC04, KN-AC06 |
| KN-N04 | Índices derivados, reconstruíveis, separados por geração e sem perda de personalização em caso de falha. | KN-AC05, KN-AC07 |
| KN-N05 | Políticas em Rust sob o [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md). Stores e índices persistem dados técnicos. | DB-01, KN-AC07 |

## Camadas e confiança

| Camada operacional | Origem e fronteira | Como aparece |
| --- | --- | --- |
| Oficial | Conteúdo curado pelo Cerberus, de autoria própria ou republicado com licença e atribuição. Fontes reconhecidas, como MITRE e NIST, mantêm a autoria original. | Selo editorial do pacote, publicação original, versão e validade. A licença da fonte é registrada por documento. |
| Comunitária | Terceiros com procedência e integridade avaliadas. A assinatura identifica editor e integridade conforme a política. | Comunidade, autor, data de revisão e validade. A instalação depende de escolha da pessoa usuária. |
| Pessoal | Documentos da pessoa usuária e suas coleções locais. Visibilidade e seleção definidas na aplicação. | Coleção pessoal com origem e versão. Conteúdo privado fica fora de exportações por padrão. |
| Evidência local | Observações e achados obtidos por porta tipada de leitura, condicionados à autorização com escopo da sessão. | Resultado observado ou inferência do scanner, com cobertura e contexto separados do material de referência. |

Referências externas reconhecidas são uma **categoria de procedência** preservada em documentos, mesmo quando citadas ou importadas em outra camada. Afiliação editorial, autorização de acesso, licença, validade e tipo de evidência são campos distintos. Assinatura do pacote, curadoria e observação do scanner respondem a perguntas diferentes.

**Fronteira funcional.** A explicação replica o resultado do scanner somente como dado atribuído, com a cobertura original. A política de classificação, bloqueio, quarentena e exclusão permanece nos casos de uso responsáveis. Guias de recuperação são apresentados como informação contextual. O Knowledge oferece uma camada explicativa sem poderes de ação. [Contratos do scanner](../03-Arquitetura/Contratos.md) · [ADR de acesso a evidências](../08-ADRs/ADR-007-Knowledge-e-Evidencias.md).
