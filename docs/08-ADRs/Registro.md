---
id: ADR-INDEX
title: Registro de decisões arquiteturais
status: vigente
owner: arquitetura
updated: 2026-11-20
---

# Registro de decisões arquiteturais

[Portal](../00-Inicio/Home.md) · [Matriz crítica](../01-Fundamentos/Matriz-de-Decisoes-Iniciais.md)

| ID | Decisão | Estado | Evidência que permite fechar ou reavaliar |
| --- | --- | --- | --- |
| ADR-001 | [Regras de negócio na aplicação](ADR-001-Regras-de-negocio-na-aplicacao.md) | DECISÃO APROVADA pelo mantenedor | Alteração requer autorização explícita e ADR sucessor. |
| ADR-002 | [Núcleo local e fronteira de parser](ADR-002-Nucleo-e-fronteiras.md) | DECISÃO PROVISÓRIA. Limites do produto e princípio estático registrados separadamente no ADR. | `EXP-01`, isolamento observado e necessidade real de concorrência. |
| ADR-003 | [Persistência, eventos e projeção](ADR-003-Persistencia-e-Grafo.md) | DECISÃO PROVISÓRIA | `EXP-02`, recuperação e consultas representativas. |
| ADR-004 | [Evidência, cobertura e classificação](ADR-004-Evidencia-e-Cobertura.md) | DECISÃO PROVISÓRIA | Corpus benigno, contrato e matriz de resultados verificados. |
| ADR-005 | [Busca offline do Knowledge](ADR-005-Busca-do-Knowledge.md) | DECISÃO PROVISÓRIA | Benchmark de recuperação, recursos e isolamento em K2/K3. |
| ADR-006 | [Pacotes e atualizações do Knowledge](ADR-006-Pacotes-do-Knowledge.md) | DECISÃO PROVISÓRIA | Formato, licença, assinatura, recuperação e preservação de dados em K5. |
| ADR-007 | [Acesso do Knowledge a evidências](ADR-007-Knowledge-e-Evidencias.md) | DECISÃO PROVISÓRIA | Contrato do scanner, autorização e separação de origens verificados em K6. |
| ADR-008 | [Ledger de avaliação de engenharia](ADR-008-Ledger-de-Avaliacao.md) | DECISÃO PROVISÓRIA | Rodadas reais do corpus local, baseline `PERF-01` e chegada da persistência da F3. |
| ADR-009 | [Contenção do worker de parsing](ADR-009-Contencao-do-Worker.md) | DECISÃO PROVISÓRIA | Fuzzing de parser e protocolo (`SEC-01`), LPAC adotado e custo por item. |
| ADR-010 | [Protótipo web da experiência desktop](ADR-010-Prototipo-Web.md) | DECISÃO PROVISÓRIA | Validação de UX e compatibilidade da porta na fase F4. |
| ADR-011 | [Histórico de análises em SQLite](ADR-011-Historico-em-SQLite.md) | DECISÃO PROVISÓRIA | `EXP-02` (carga e recuperação), reclassificação ou falha do SQLite no orçamento. |
| ADR-012 | [Assinatura Authenticode verificada no núcleo](ADR-012-Assinatura-Authenticode.md) | DECISÃO PROVISÓRIA | Catálogos do sistema, revogação, objetos internos ou malware assinado empacotado no corpus. |
| ADR-013 | [Leitura de 7z e RAR no worker](ADR-013-Leitura-de-7z-e-RAR.md) | DECISÃO PROVISÓRIA | Licença do UnRAR antes do lançamento, RAR 4 ou multivolume no corpus, leitor de RAR em Rust puro. |
| ADR-014 | [Shell desktop com Tauri 2](ADR-014-Shell-Desktop-Tauri.md) | DECISÃO PROVISÓRIA | Histórico na janela (F4.3), ACL de comandos (F4.4), tamanho e tempo de build na F5. |
| ADR-015 | [Classificador estático em shadow mode](ADR-015-Classificador-Estatico.md) | DECISÃO PROVISÓRIA | Paridade de features (`EXP-06`), `ML-01` a `ML-03` e licença do dataset antes de distribuir modelo. |
| ADR-016 | [Ferramentas externas contidas](ADR-016-Ferramentas-Externas-Contidas.md) | DECISÃO PROVISÓRIA | EXP-08 (DiE em LPAC), `TOOL-01` e cada nova ferramenta ou versão maior. |
| ADR-017 | [Risco, confiança e cobertura separados](ADR-017-Risco-Confianca-Cobertura.md) | DECISÃO PROVISÓRIA | `COV-01` com a primeira ferramenta e o roteador medidos. |
| ADR-018 | [Roteamento adaptativo e fusão de evidências](ADR-018-Roteamento-e-Fusao.md) | DECISÃO PROVISÓRIA | Taxa de escalonamento por perfil (H3) e `FUS-01` (H6). |
| ADR-019 | [Catálogo local e snapshots do Studio](ADR-019-Catalogo-e-Snapshots-do-Studio.md) | PROPOSTA PARA REVISÃO | Paridade do perfil rápido, DB-01, restauração e recuperação após queda. |
| ADR-020 | [Telemetria local, identidade de processos e fronteiras do Sentinel](ADR-020-Sentinel-Telemetria-e-Fronteiras.md) | DECISÃO PROVISÓRIA | Snapshots Win32, `DB-01` em `sentinel.sqlite`, `WIN-01` e correlação de timeline (`S1–S4`). |
| ADR-021 | [Isolamento avançado em laboratório offline (P3)](ADR-021-Isolamento-Avancado-em-Laboratorio.md) | PROPOSTA PARA REVISÃO | Aprovação do mantenedor (D4) e validação da fronteira com sondas benignas na VM (D9). |
| ADR-022 | [Quarentena real no desktop, opcional e desligada por padrão](ADR-022-Quarentena-Real.md) | DECISÃO PROVISÓRIA | `T-QUAR-01` e `T-GUI-04`: só ameaça identificada, hash conferido antes e depois, restauração e exclusão confirmadas. |
| ADR-023 | [Dado sem código reconhecido pelo conteúdo](ADR-023-Dados-sem-Codigo.md) | DECISÃO PROVISÓRIA | `T-DATA-01` e `eval compare` no corpus de mods: só inconclusivo vira sem evidência em dado, nenhuma ameaça ou suspeito novo. |

Use o [modelo de ADR](../99-Templates/Engenharia.md) quando uma mudança alterar um contrato ou cruzar fronteira de confiança. Mantenha decisões substituídas no histórico com link para a sucessora. IDs deste registro pertencem ao repositório. Os PDFs propõem séries de IDs que servem apenas como referência.
