---
id: STUDIO-EXPERIENCIA
title: Experiência e personalização
status: planejado
owner: engenharia
updated: 2026-11-19
---

# Experiência e personalização

[Dossiê](Studio.md) · [Critérios por etapa](Entrega.md)

Na tela de análise, o usuário escolhe um arquivo e usa o perfil rápido. No resultado, pode abrir **Configuração usada**, conferir etapas por objeto e examinar a população que sustentou cada medição. O usuário avançado duplica o perfil, edita um rascunho, simula e compara o efeito sobre análise, custo e métricas antes da ativação. Mudanças de rascunho nunca modificam uma análise em curso.

| Área | Curto prazo | Evolução |
| --- | --- | --- |
| Model Studio | Registrar, importar, inspecionar compatibilidade e procedência, escolher nome, descrição, ícone, cor e mascote. Ativar individualmente por perfil e recuperar a revisão anterior. | Histórico de treinos, arquitetura, hiperparâmetros, importância de features, calibração, comparação e exportação conforme licença. Dados ausentes ficam identificados. |
| Pipeline Studio | Lista acessível de nós, portas, condições e conexões. Simular elegibilidade, orçamento, dependências e motivos de omissão. | Canvas sincronizado com a lista, etapas paralelas, cancelamento, cache por estágio, observabilidade e compartilhamento de revisões. |
| Profile Manager | Criar, editar, duplicar, importar, exportar e restaurar. Rápido usa o percurso estático atual. | Inteligente e completo seguem ADR-018. Gamer e baixo consumo dependem do benchmark de jogos. Forense e pesquisa explicitam custo, cobertura e autorização. Personalizado parte de qualquer revisão. |
| Risk Studio | Expor motivos de risco, confiança, cobertura, abstenção e revisão. Prévia do limiar mostra impacto em FP e recall na população medida. | Fusão aprendida depende de previsões fora da amostra, calibração, independência e gate específico. A classificação jamais promete segurança. |
| Resource Studio | Mostrar limites e consumo de CPU, RAM, paralelismo, prioridade, tempo, cache e disco. Explicar interrupções. | Perfis de economia e jogos, seleção CPU/GPU, VRAM e temperatura condicionadas a sensores e backend medidos. Distinguir limite solicitado, efetivo e observação indisponível. |
| Benchmark Studio | Ler exportações do Lab e do ledger. Comparar matriz de confusão, ROC/PR, calibração, FP por categoria e janela, abstenções e divergências quando existirem dados. | Regressão com latência p50/p95, throughput, RAM, CPU e medições com cache frio e quente. |
| Knowledge Studio | Inventário de fonte autorizada, licença, versão e citações. | Recuperação configurável, grafo, embeddings e modelo de linguagem local segundo K0–K8. Exibir a versão recuperada e separar evidência de interpretação gerada. |
| Tool Studio | Registrar ferramenta opcional, formatos, versão, licença, permissões e estado. Instalação manual independente da ativação. | DiE como primeiro candidato mediante EXP-08. Cada adaptador recebe avaliação própria. |
| Report Studio | JSON estruturado e projeções Markdown e HTML com seleção de seções. Escapar texto de arquivos e evidências ao renderizar. | PDF para leitura, CSV para tabelas com metadados associados, SARIF para achados mapeáveis e STIX para objetos de inteligência aplicáveis. Documentar perdas por formato. |
| Appearance Studio | Reutilizar pixel art, tokens, mascotes, densidade, tipografia e gráficos. Sons desligados por padrão e suporte a movimento reduzido. | Layout de dashboards e temas locais. Conservar foco visível e sinais textuais de risco em qualquer paleta. |

## Escolha tecnológica do editor

Comparação documental em 19/11/2026. O frontend já usa React, TypeScript, Vite e Tauri 2. A lista usa os componentes atuais e tem o menor custo inicial. React Flow oferece editor de nós para React, licença MIT no núcleo e suporte documentado a teclado e leitores de tela. É o primeiro candidato ao canvas. Rete.js oferece um renderer React e arquitetura de plugins. A flexibilidade acrescenta módulos a integrar e revisar. Conferir licença de cada pacote selecionado e fixar a versão no experimento. [React Flow](https://github.com/xyflow/xyflow), [acessibilidade](https://reactflow.dev/learn/advanced-use/accessibility), [Rete.js](https://github.com/retejs/rete) e [renderer React](https://retejs.org/docs/guides/renderers/react/).

No WebView2, montar o mesmo DAG com bifurcação e junção, introduzir um ciclo, ler o diagnóstico Rust, corrigir uma conexão só com teclado, salvar e reabrir na lista. Comparar acessibilidade, tempo de interação, tamanho adicional do bundle e paridade do documento exportado. Manter a lista como editor de produção se o canvas duplicar a execução, perder informações ou impedir edição sem mouse.
