---
id: ADR-002
title: Núcleo local e fronteira de parser
status: provisorio
owner: arquitetura
updated: 2026-11-17
---

# Núcleo local e fronteira de parser

[Registro](Registro.md) · [Arquitetura](../03-Arquitetura/Arquitetura-Inicial.md) · [EXP-01](../09-Experimentos/Primeira-Fatia.md)

**Contexto.** O primeiro caso de uso é estático, Windows e sob demanda. O volume de trabalho e a compatibilidade da sandbox ainda precisam de medição. O Integrado pp. 3–8 propõe múltiplos processos, Tokio e um agente local.

**Decisão provisória.** Uma entrada CLI, um núcleo Rust modular e um processo de teste para parsing de bytes não confiáveis. Canais limitados e prioridade para a seleção ativa quando houver concorrência. Começar com poucos módulos e extrair crates conforme houver contratos de compilação e testes independentes. Use a mesma versão de política por sessão. UI e um serviço Windows podem ser avaliados quando existir consumidor independente ou ciclo de vida que justifique.

**Fronteira de segurança.** Análise estática lê dados inertes. O host não executa a entrada. O processo de parser recebe leitura controlada por escopo e funciona sob limites e privilégio reduzido demonstráveis. AppContainer ou LPAC e Job Objects são candidatos com papéis distintos. Ver [ameaças](../04-Seguranca/Modelo-de-Ameacas.md) e [fontes](../02-Pesquisa/Tecnologias.md).

**Alternativas e custo.** Parser em processo dá integração e depuração simples, porém estende ao núcleo o impacto de falhas. Microsserviços, broker, serviço elevado e múltiplos parsers no primeiro marco têm custos de distribuição e confiança sem requisito demonstrado. Fila em memória exige política explícita de perda e cancelamento.

**Reavaliação.** Execute a fatia com casos seguros. Registre latência de abrir o worker, RAM, resultado de acesso negado, continuidade após falha e cobertura. Bloqueie o uso com arquivos desconhecidos fora do experimento até a validação da fronteira.
