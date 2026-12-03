---
id: ADR-006
title: Pacotes e atualizações do Cerberus Knowledge
status: provisorio
owner: seguranca
updated: 2026-11-17
---

# Pacotes e atualizações do Cerberus Knowledge

[Registro](Registro.md) · [Segurança e atualização](../11-Knowledge/Seguranca-e-Atualizacao.md) · [Roadmap](../11-Knowledge/Roadmap.md)

**Contexto.** Material oficial muda em ritmo distinto do aplicativo. Coleções pessoais têm ciclo próprio. Um pacote de terceiros pode ser íntegro e, ainda assim, trazer conteúdo falso, incompatível, obsoleto ou sem licença adequada.

**Decisão provisória.** Distribuir inicialmente coleção oficial como dados locais. Para atualizações independentes, experimentar pacote autocontido com manifesto aberto, versões e hashes, mais assinatura e metadados de confiança para publicação. Definir confiança por origem, chave e escopo do publicador na aplicação. Receber conteúdo em staging, construir geração isolada, verificar compatibilidade e publicar atomicamente após testes. Recuperação local exige autorização conforme a política e preserva exclusões e desativações. O arquivo `.ckpack` e o perfil de distribuição continuam candidatos.

**Alternativas e custos.** Arquivos junto do executável reduzem complexidade inicial, porém atrelam o ciclo de atualização. Diretório ou arquivo autocontido reduz dependências entre pacotes. Deltas e catálogo exigem versionamento, integridade e operação adicionais. Reutilizar mecanismos avaliados pela atualização do produto protege chaves e evita duplicar confiança. TUF é referência a avaliar, com custo de chaves, metadados e recuperação. [Especificação TUF](https://theupdateframework.github.io/specification/latest/).

**Aplicação e evidência.** A decisão de instalar, substituir, reter ou restaurar ocorre em Rust. Adaptadores armazenam metadados, gerenciam transações e recuperam bytes. Fechar a decisão após compatibilidade do manifesto, revisão de licenças, rejeição de pacote inválido, teste de falhas e preservação de dados pessoais em `KN-AC04`, `KN-AC05`, `KN-AC07`, `SEC-03` e `DB-01`. [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md).
