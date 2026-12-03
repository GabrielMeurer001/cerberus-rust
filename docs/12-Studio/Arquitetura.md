---
id: STUDIO-ARQUITETURA
title: Arquitetura e operação propostas
status: planejado
owner: engenharia
updated: 2026-11-19
---

# Arquitetura e operação propostas

[Dossiê](Studio.md) · [Contratos](Contratos.md) · [Modelo de ameaças](../04-Seguranca/Modelo-de-Ameacas.md) · [ADR proposto para o catálogo](../08-ADRs/ADR-019-Catalogo-e-Snapshots-do-Studio.md)

```mermaid
flowchart LR
  UI["React e Tauri"] --> APP["Casos de uso Rust"]
  CLI["CLI"] --> APP
  APP --> DOM["Domínio puro"]
  APP --> CAT["Catálogo e snapshots"]
  APP --> RUN["Scanner"]
  RUN --> W["Worker de parsing contido"]
  RUN --> T["Ferramenta em processo contido"]
  RUN --> HIST["ScanReport e histórico"]
  L["Exportação concluída do Lab"] --> IMP["Validação de importação"]
  P["Pacote selecionado"] --> IMP
  IMP --> CAT
```

```mermaid
flowchart TD
  P["Perfil em revisão exata"] --> D["Pipeline"]
  P --> R["Política e orçamento"]
  D --> C["Componentes e contratos de portas"]
  C --> S["Snapshot resolvido no início"]
  R --> S
  S --> H["Execução observada por objeto"]
  S --> B["Medições compatíveis por população e ambiente"]
```

Manter tipos e invariantes no domínio do crate atual. Os casos de uso de importação, resolução, simulação e ativação coordenam portas de persistência e execução. Os parsers recebem bytes limitados. A CLI e a ponte Tauri chamam os mesmos casos de uso. O frontend mantém formulários e layout em módulos de funcionalidade, e apresenta diagnósticos tipados vindos da porta. O scanner permanece utilizável com o conjunto básico local.

## Resolução, identidade e execução

1. O usuário importa uma cópia local. O importador limita quantidade, bytes e expansão antes de descompactar, rejeita caminhos absolutos, travessia, links e colisões de nomes no Windows. Verifica tamanho, digest, origem, política de licença e compatibilidade antes de publicar. Integridade sozinha não autentica o autor.
2. Registrar a revisão inativa e seu diagnóstico. Distinguir catalogado, compatível, selecionado e aplicado. Um componente de pesquisa pode ser inspecionado mesmo quando o executor não suporta seu formato.
3. Resolver referências por tipo, ID, revisão e SHA-256. Gerar diff de etapas, custo e medições afetadas. O usuário ativa explicitamente o perfil com revisão esperada. Diante de conflito, reler o estado e reapresentar o diff.
4. No início da análise, fixar snapshot imutável com versões, hashes, regras, orçamentos, política e executor efetivos. Incluir referência opcional ao snapshot no relatório futuro. Cada objeto registra etapas aplicadas e estados de cobertura. Preservar resultado parcial no cancelamento.
5. Para simulação, ordenar topologicamente, validar portas, regras de falha, predicados e limites no Rust. Mostrar caminhos condicionais cuja elegibilidade depende de observação futura. No executor, habilitar nós independentes dentro do orçamento global. Timeout encerra o estágio e seus processos. Registrar duração, dependências, cobertura e motivo da omissão. Cache por bytes, versão do executor e entradas analíticas efetivas do estágio. Uma falha nunca supre evidência negativa.

## Armazenamento e recuperação

Propor um SQLite separado do histórico na área local do Cerberus. Armazenar registros de identidade e revisão, referências entre revisões, ponteiro ativo, snapshots e eventos de auditoria. Indexar identidade e revisão para resolução e digest para deduplicação. Artefatos volumosos e políticas autoritativas ficam em arquivos versionados e verificados. O banco registra digest e proveniência. As decisões de autorização, política, retenção, compatibilidade e validade científica pertencem ao Rust. [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md).

Publicar bytes verificados em destino imutável antes de confirmar referências e auditoria em transação. Reimportar os mesmos bytes é idempotente. Recusar a reutilização de uma identidade e revisão com digest diferente. Uma queda antes do commit permite reconciliar órfãos. A coleta considera snapshots históricos, perfis ativos, backups e operações em andamento. Usar revisão esperada para escritores concorrentes.

Backup consistente inclui imagem do catálogo e todos os artefatos alcançáveis daquela revisão. Restaurar em área separada, conferir hashes e referências e só então trocar a seleção. Rollback reativa snapshot válido por nova entrada de auditoria. Restaurar padrões cria nova revisão. Exportação enumera arquivos por digest e sinaliza artefatos que a licença impede redistribuir.

## Matriz de permissões

| Ator | Autoridade e entrada permitida | Limite e resposta à falha |
| --- | --- | --- |
| UI, CLI e documento importado | Solicitar operações tipadas e apresentar dados | Rust verifica autorização. Texto, tema, template e manifesto não conferem capacidade nem executam scripts. |
| Importador | Ler pacote selecionado e escrever staging privado | Formatos declarativos, limites antes da alocação e verificação de identidade antes da ativação. |
| Worker estático | Examinar cópia ou bytes delimitados por objeto | Aplicar contenção existente e validar resposta. Saída inválida produz falha registrada. |
| Adaptador externo revisado | Executar binário fixado em processo próprio, com entrada privada, sem shell | Verificar hash, AppContainer/LPAC conforme experimento, Job Object, sem rede, saída e prazo limitados. Falha de contenção impede a execução. [ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md). |
| Knowledge | Indexar fontes autorizadas e citar revisões recuperadas | Acesso a evidências requer autorização própria. Instruções em documentos são conteúdo. [ADR-007](../08-ADRs/ADR-007-Knowledge-e-Evidencias.md). |
| Laboratório dinâmico | Receber solicitação autorizada para uma execução em infraestrutura dedicada | Nenhum perfil, condição do DAG ou pacote concede essa autorização. Emulação é opção explícita distinta. [ADR-018](../08-ADRs/ADR-018-Roteamento-e-Fusao.md). |
