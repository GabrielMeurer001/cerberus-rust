---
id: ADR-010
title: Protótipo web da experiência desktop
status: provisorio
owner: arquitetura
updated: 2026-11-18
---

# Protótipo web da experiência desktop

[Registro](Registro.md) · [Roadmap](../07-Planejamento/Roadmap.md) · [Execução local](../../frontend/README.md) · [Validação](../06-Qualidade/Validacao-do-Prototipo-Desktop.md)

**Contexto.** É possível verificar a navegação, a leitura de achados e o grafo antes de existir projeção durável de eventos ou uma interface nativa. A experiência precisa manter as distinções entre execução, avaliação e cobertura descritas no [ADR-004](ADR-004-Evidencia-e-Cobertura.md).

**Decisão provisória.** Implementar o protótipo web em `frontend/`, com React, TypeScript, Vite, CSS modular em estilo game HUD 16-bit (fonte pixelada empacotada offline via `@fontsource/silkscreen` sob OFL-1.1, arte pixelada em PNG empacotada localmente (seis gatos companheiros com poses estáticas, cena lo-fi e ilustrações; origem em `frontend/src/assets/ORIGEM.md`), paleta ameixa/rosa/creme, nome personalizável na tela inicial e gráficos em SVG/CSS puro). A porta de varredura define lista de sessões, início, cancelamento, snapshot, assinatura de deltas e relatório; portas locais separadas simulam busca/chat explicativo do Knowledge (com citações, contexto autorizado da análise e abstenção) e trilha de quarentena. O simulador aceita somente IDs do catálogo e retém uma sessão ativa por vez. Sua projeção usa um cursor monotônico por sessão conforme o [ADR-003](ADR-003-Persistencia-e-Grafo.md). Snapshot e deltas simulados usam versão `1` própria, distinta da versão do relatório Rust.

**Compatibilidade.** O adaptador de relatório aceita a major `0` do `ScanReport` e conhece os formatos até o esquema 0.7.0 (inclusive `seven_zip` e `rar`, [ADR-013](ADR-013-Leitura-de-7z-e-RAR.md)); a fixture de contrato é um relatório real da CLI 0.7.0 ([plano da F4](../07-Planejamento/Plano-F4.md)), valida a forma dos campos consumidos e preserva avaliação, cobertura, IDs e proveniência. A construção do grafo no simulador usa relações explícitas das fixtures. O contexto de falso positivo é fornecido pela revisão da fixture. A interface apresenta a decisão recebida, nunca executa ações destrutivas ou automáticas pelo chat e mantém preferências visuais (movimento, modo lo-fi/CRT opcional, companheiro escolhido e nome da tela inicial) e a organização de Projetos no armazenamento local. Projetos só agrupam análises para apresentação (agrupamento automático por alvo e projetos manuais); não alteram sessões nem resultados e serão trocados por persistência do núcleo quando houver. Sessões, relatórios, quarentena simulada e histórico das varreduras vivem na memória do navegador.

**Fronteira e alternativas.** O servidor de desenvolvimento escuta no loopback com zero requisições externas. As telas usam dados sintéticos empacotados enquanto o shell nativo fica para F4, quando o scanner e a fronteira de IPC puderem ser validados separadamente. O stream operacional, o store, a base real do Knowledge e a autorização de ações permanecem responsabilidades da aplicação Rust.

**Histórico e leitura no chat do protótipo.** O histórico usa IndexedDB para recuperar conversas após recarga, com uma transação por alteração e verificação de revisão quando duas abas escrevem. As interações gerais completas ficam no armazenamento durável. Perguntas vinculadas a análise persistem como marcadores sem detalhes. O conteúdo contextual fica em memória durante a visita e depende do escopo autorizado para reapresentação, conforme o [ADR-007](ADR-007-Knowledge-e-Evidencias.md). O armazenamento recebe a projeção decidida pela aplicação, conforme o [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md). A preferência visual do campo da pergunta usa o `localStorage`. A coluna principal prioriza a leitura e o histórico abre em uma janela própria. O chat continua disponível com armazenamento em memória quando a gravação local está indisponível. IndexedDB limita as escritas aos registros afetados e permite testar o commit e a concorrência. Reavaliar a compatibilidade do histórico e da autorização antes de portar a funcionalidade para um shell nativo. [Plano e critérios](../07-Planejamento/Plano-Chat-do-Prototipo.md).

**Reavaliação.** Levar a porta para F4 após estabilizar o contrato, validar paridade CLI/GUI e escolher o shell Windows. A integração do grafo real depende de F3. A retirada do diretório isolado e de suas referências reverte o experimento.
