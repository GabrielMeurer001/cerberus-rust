---
id: ACOMPANHAMENTO-FASES
title: Acompanhamento das fases do Cerberus
status: vigente
owner: engenharia
updated: 2026-11-19
---

# Acompanhamento das fases do Cerberus

**Atualizado em 18/11/2026.** F0 e F1 concluídas no escopo inicial. F2 está em andamento. F3 já tem histórico, F4 já roda análises reais no desktop e F5 aguarda a validação da primeira distribuição. A pesquisa P1 tem um modelo experimental local. O Knowledge tem a documentação inicial de K0 e aguarda F2 para avançar.

Em **F2**, faltam a avaliação de eficácia e os testes pendentes de 7z/RAR. Em **F4**, falta testar o pacote em Windows limpo. A avaliação do modelo experimental (**P1**) pode avançar em paralelo.

Caixas marcadas indicam entregas ou verificações com evidência registrada, dentro do escopo indicado. As caixas abertas mostram trabalho pendente, planejado ou bloqueado. O [roadmap de engenharia](../07-Planejamento/Roadmap.md) e os [critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md) detalham as condições de avanço.

## Produto · F0 a F5

### F0 · Fundação — concluída no escopo inicial

- [x] Definir o escopo do scanner, os contratos iniciais, o modelo de ameaças e a regra de manter as decisões de negócio em Rust. [Portal de engenharia](../00-Inicio/Home.md) · [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md)
- [x] Validar estrutura, navegação, diagramas e descoberta das skills iniciais. [Relatório de validação](../06-Qualidade/Relatorio-de-Validacao-Inicial.md)
- [ ] Exercitar as skills em sessões independentes (`SK-02`) e abrir o vault no Obsidian nativo. Ambos seguem `NOT TESTED`. [Relatório de validação](../06-Qualidade/Relatorio-de-Validacao-Inicial.md)

### F1 · Primeira análise — concluída no escopo inicial

- [x] **F1a** Entregar a primeira análise via CLI com PE/ZIP, evidências, lacunas de leitura e relatório JSON. [EXP-01](../09-Experimentos/Primeira-Fatia.md)
- [x] **F1b** Isolar o parser em worker Windows, testar a contenção e estabelecer a referência de desempenho. `AR-01`, `DET-01` e `SEC-01` passaram na matriz registrada. [EXP-01](../09-Experimentos/Primeira-Fatia.md) · [ADR-009](../08-ADRs/ADR-009-Contencao-do-Worker.md) · [EXP-03](../09-Experimentos/Fuzzing.md)
- [ ] Implementar e validar fila e cancelamento quando esse fluxo entrar no escopo (`AR-02`, `NOT TESTED` porque ainda não existe). [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)

### F2 · Detecção estática — em andamento

- [x] Entregar lista de hashes, pacote base YARA-X e inicialização de corpus pela CLI. [Roadmap](../07-Planejamento/Roadmap.md) · [EXP-04](../09-Experimentos/Pacote-de-Regras.md)
- [x] Medir falsos alarmes no corpus benigno. Foram 8.000 arquivos sem alerta de ameaça e um resultado suspeito em mods. `DET-02` tem aceite provisório, com rótulos por origem. [EXP-04](../09-Experimentos/Pacote-de-Regras.md) · [EXP-05](../09-Experimentos/Corpus-de-Mods.md) · [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)
- [x] Entregar verificação Authenticode para PE empacotado e leitura de 7z/RAR no worker. Reavaliar a cobertura no corpus de mods e registrar as condições da licença do UnRAR. [ADR-012](../08-ADRs/ADR-012-Assinatura-Authenticode.md) · [ADR-013](../08-ADRs/ADR-013-Leitura-de-7z-e-RAR.md) · [EXP-05](../09-Experimentos/Corpus-de-Mods.md)
- [ ] Fechar a avaliação de eficácia por formato e família (`DET-03`, `BLOCKED` até existir corpus autorizado com rótulos independentes). [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)
- [ ] Tratar as lacunas do libFuzzer em 7z/RAR. O link da DLL do 7z bloqueou o alvo, e o alvo atual de RAR roda sem o extrator. As mutações determinísticas dos dois formatos já passaram. [EXP-03](../09-Experimentos/Fuzzing.md)

### F3 · Histórico e grafo — histórico entregue

- [x] **F3.1 a F3.3** Entregar a porta de histórico em Rust, o adaptador SQLite e a gravação e consulta pela CLI. `DB-01` passou no escopo da F3. [Plano da F3](../07-Planejamento/Plano-F3.md) · [ADR-011](../08-ADRs/ADR-011-Historico-em-SQLite.md)
- [x] **F3.4** Verificar reabertura após interrupção, integridade da projeção e falta de espaço emulada. `DB-02` e `AR-04` têm cobertura parcial. [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)
- [x] **F3.5** Cumprir o orçamento do benchmark SQLite. **F3.6** Importar rodadas de avaliação em um banco separado para engenharia. [EXP-02](../09-Experimentos/Benchmark-de-Persistencia.md) · [ADR-008](../08-ADRs/ADR-008-Ledger-de-Avaliacao.md)
- [ ] Validar `scan --history` de ponta a ponta para desempenho. Faltam também ensaios de queda de energia (hardware ou VM), restore (depende de rotina de backup) e migração (existe apenas a versão 1). [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)
- [ ] Avaliar se vale materializar o grafo no armazenamento e medir o ganho. Stream, cursor e retomada após lacuna seguem `NOT TESTED` porque ainda não foram implementados. [ADR-003](../08-ADRs/ADR-003-Persistencia-e-Grafo.md) · [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)

### F4 · Desktop — aplicativo funcional, validação de distribuição pendente

- [x] **F4.1 e F4.2** Validar a paridade com o relatório da CLI no contrato 0.7.0 e rodar análises reais no Tauri. A aba Grafo deriva a visualização dos dados do relatório. [Plano da F4](../07-Planejamento/Plano-F4.md) · [ADR-014](../08-ADRs/ADR-014-Shell-Desktop-Tauri.md)
- [x] **F4.3 e F4.4** Reabrir análises antigas pelo histórico desktop e verificar permissões de comandos e política de segurança do conteúdo (CSP) no fluxo testado. [Plano da F4](../07-Planejamento/Plano-F4.md)
- [x] **F4.5** Montar pacote com binários, avisos de terceiros, SBOMs e somas SHA-256. Build, SBOMs e somas passaram na execução manual do GitHub Actions. [Plano da F4](../07-Planejamento/Plano-F4.md)
- [x] **Protótipo web** Entregar novas conversas, histórico local do chat e opção de fonte ao digitar. O aceite registrado usa dados simulados. [Validação do protótipo](../06-Qualidade/Validacao-do-Prototipo-Desktop.md)
- [ ] Testar o pacote em Windows limpo (`NOT TESTED`) e fazer a primeira tag para gerar o rascunho da release. [Plano da F4](../07-Planejamento/Plano-F4.md)
- [ ] Adicionar a busca por hash na interface. Completar as verificações de privacidade de `SEC-02`, a avaliação manual do protótipo com Narrador e zoom de 200% e o teste de compreensão dos achados com o público-alvo. Esses ensaios seguem `NOT TESTED`. [Plano da F4](../07-Planejamento/Plano-F4.md) · [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md) · [Validação do protótipo](../06-Qualidade/Validacao-do-Prototipo-Desktop.md)

### F5 · Distribuição pública — aguardando os pré-requisitos da release

- [ ] Fechar os critérios aplicáveis de contenção, privacidade e distribuição (`SEC-01`, `SEC-02` e `REL-01`) sobre o pacote candidato e registrar os Windows e formatos testados. `REL-01` está `BLOCKED` na matriz. [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)
- [ ] Validar a atestação de proveniência. A etapa fica indisponível enquanto o repositório for privado, conforme o plano. [Plano da F4](../07-Planejamento/Plano-F4.md)
- [ ] Publicar a primeira versão pelo GitHub Releases, com binários, `SHA256SUMS`, atestação, SBOMs, avisos de terceiros e notas de release. [Roadmap](../07-Planejamento/Roadmap.md) · [ADR-013](../08-ADRs/ADR-013-Leitura-de-7z-e-RAR.md)

## Pesquisa e extensões · P1 a P4

### P1 · Classificador estático — em andamento

- [x] Validar as 2.394 colunas EMBER v3 reproduzidas em Rust em 2.044 PEs benignos e integrar inferência LightGBM opcional na CLI em *shadow mode*, com a avaliação do scanner preservada. [EXP-06](../09-Experimentos/Paridade-de-Features.md) · [ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md)
- [x] Conferir os SHA-256 do EMBER2024 Win64 e materializar a divisão temporal. Os arquivos da divisão estão em `corpus/local/ember2024/splits_v1/` neste workspace. [Manifesto do dataset](../../tools/ml/manifesto_ember2024.json)
- [x] Registrar uma execução experimental LightGBM do laboratório local (G1), com relatório e modelo exportado em `models/lgbm-ember2024-g1/`. A evidência desta entrega é local.
- [x] Avaliar modelos externos sem vazamento: registry com revisão e SHA-256 fixos, trava de interseção com o treino do modelo e teste selado. O EMBER2024 oficial fica só como comparador. No challenge set, o G1 empata com ele nos limiares altos, mas no limiar operacional detecta só 7% do malware evasivo. Warm-start, destilação e fusão com o oficial foram rejeitados. [EXP-07](../09-Experimentos/Modelos-Externos.md)
- [x] Medir falsos positivos em software ligado a jogos (rodada 1, 68 mil PEs de uma máquina e de releases oficiais). As regras de produção dão 0 de 1.886. O G1 erra em PyInstaller sem assinatura (5 FP do Heroic) e fica com limite de 0,050% em 23.470 PE64 nativos; o `GAME-01` falha para o G1, que segue em shadow. [EXP-09](../09-Experimentos/Gaming-Benchmark.md)
- [ ] Fechar a validação de proveniência e separação dos dados (`ML-01`), medir em teste cego o ganho de detecção ao mesmo teto de falsos positivos (`ML-02`) e medir reprodução, tempo e memória do *shadow mode* (`ML-03`). A matriz oficial ainda mantém os três critérios `BLOCKED`. [ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md) · [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)
- [ ] Avaliar as etapas opcionais descritas em `lab/README.md`. G2 compara XGBoost e CatBoost, G3 avalia MLP, G4 prevê SHAP e gráficos, G5b prevê ONNX sob condição e G6 propõe um piloto com GNN.

### P5 · Arquitetura híbrida — H0 a H3 entregues

- [x] **H0** Documentar diagnóstico, pesquisa das camadas, modelos especializados, ADRs de ferramentas contidas, cobertura e roteamento, Gaming Benchmark e critérios novos. [Arquitetura híbrida](../03-Arquitetura/Arquitetura-Hibrida.md) · [Plano](../07-Planejamento/Plano-Arquitetura-Hibrida.md)
- [x] **H1** Estrutura PE no relatório (entropia por seção, exports, overlay, .NET, Rich, recursos e anomalias) e estágios tipados `ml` e `signature`, contrato 0.9.0 e Inspetor. No corpus de mods, 3.157 casos sem nenhuma mudança de avaliação ou de leitura contra a versão anterior. [ADR-017](../08-ADRs/ADR-017-Risco-Confianca-Cobertura.md) · [Contratos](../03-Arquitetura/Contratos.md)
- [x] **H2** Sandbox de ferramentas por perfil AppContainer, `cerberus tools install/list`, perfil `scan --profile completo` e DiE 4.0.0 em shadow. O DiE não inicia em LPAC e roda em AppContainer comum, com cerca de 1 s por arquivo; nos 30 executáveis medidos nenhuma avaliação mudou. [EXP-08](../09-Experimentos/Ferramentas-Contidas.md) · [ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md)
- [x] **H3** Perfis rápido, inteligente, completo e personalizado na CLI, com roteador na política 0.6.0. Nos 60 executáveis do Windows medidos, o inteligente não aprofundou nenhum; nos downloads oficiais do EXP-09, aprofundou só os 5 *stubs* do Heroic que o G1 marca, e o DiE identificou PyInstaller em 3. Nenhuma avaliação mudou. O desktop segue no perfil rápido. [ADR-018](../08-ADRs/ADR-018-Roteamento-e-Fusao.md)
- [x] **H4 · Win32** Modelo LightGBM para PE de 32 bits treinado no EMBER2024 Win32, um modelo por domínio no núcleo (`--model` repetido). No challenge Win32, 38% de recall no limiar; nos benignos de jogos, 5 FP em 18.526 PE32 nativos (AutoHotkey, desinstalador NSIS do Unity, proxy de injeção do Mod Organizer 2) e 0 em 20.390 .NET. Em shadow. [EXP-10](../09-Experimentos/Modelo-Win32.md)
- [x] **H4 · calibração e faixa** Tabela isotônica e faixa de revisão nos manifestos do G1 e do Win32, sem retreinar (`cerberus-lab calibrate`). O núcleo mostra a probabilidade calibrada e a faixa, e a faixa virou gatilho do perfil inteligente. [ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md) · [EXP-10](../09-Experimentos/Modelo-Win32.md)
- [x] **H4 · .NET** Modelo LightGBM para PE .NET treinado no EMBER2024 Dot_Net, calibrado, com domínio `dotnet` no núcleo: PE .NET de 32 ou 64 bits só vai para ele. No challenge .NET, 60% de recall no limiar, contra 0,1% do Win32; nos benignos, 1 FP em 23.861 .NET (processo auxiliar do launcher Hydra). Em shadow. [EXP-11](../09-Experimentos/Modelo-DotNet.md)
- [x] **H4 · ML-01 e ML-03** Auditoria de similaridade e proveniência nos três subconjuntos (0 grupos proibidos), reprodução bit a bit da inferência, treino reproduzível, overhead de p95 de 8% depois de acelerar a extração e paralelizá-la no worker. [EXP-12](../09-Experimentos/Fechamento-ML.md)
- [x] **H4 · ML-02** Protocolo pré-registrado e abertura única do teste selado: G1, Win32 e .NET aprovados (recall 87%, 89% e 79%; FPR 0,09%, 0,11% e 0,13%), com o braço sem ML como "nenhuma detecção". [EXP-13](../09-Experimentos/Protocolo-ML-02.md)
- [x] **H4 · `GAME-01` rodada 2** 6.000 pacotes Thunderstore sorteados (binários apagados depois da extração) e avaliação por domínio. O modelo .NET passa em mods: 3.175 pacotes, 0 FP, limite de 0,094%. Mods somando os domínios falham por 1 FP do G1 numa DLL nativa de Debug vazia; categorias de jogos nativos seguem insuficientes. [EXP-09](../09-Experimentos/Gaming-Benchmark.md)
- [ ] **H4 · resto** fonte de produtos de jogos nativos com volume para o `GAME-01` (o ML segue em shadow até lá), recalibrar o limiar do Win32 pela deriva, G2/G3 só com ganho pareado.
- [ ] **H5 a H9** capa e FLOSS, Structure e fusão, emulação, LLM e relatórios de laboratório, cada um com seu gate no plano.

### P2 · Health e sensores — planejada

- [ ] Mapear APIs e versões do Windows e validar leitura sem elevação, sensor ausente e perda simulada de eventos. `WIN-01` está `BLOCKED`, com `SEC-02` aplicável à privacidade. [Roadmap](../07-Planejamento/Roadmap.md) · [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)

### P3 · Isolamento avançado — planejada

- [ ] Demonstrar a necessidade, revisar o modelo de ameaças e registrar um ADR próprio. Validar qualquer nova fronteira com fixtures benignas em ambiente autorizado. [Roadmap](../07-Planejamento/Roadmap.md) · [Modelo de ameaças](../04-Seguranca/Modelo-de-Ameacas.md)

### P4 · Cerberus Knowledge — K0 documental entregue, implementação congelada até F2

Os detalhes e os gates de cada fase estão no [roadmap do Knowledge](../11-Knowledge/Roadmap.md) e nos [critérios de aceite do Knowledge](../11-Knowledge/Criterios-de-Aceite.md). Os ensaios operacionais `KN-AC01` a `KN-AC10` estão `NOT TESTED` porque dependem das implementações futuras. [Validação documental](../11-Knowledge/Validacao-Documental.md)

- [x] **K0 · Pesquisa e contratos.** Documentar requisitos, dados, ameaças, ADRs provisórios e critérios de aceite. [Validação documental](../11-Knowledge/Validacao-Documental.md)
- [ ] **K0 · Preparação do experimento.** Definir corpus editorial, perfil de máquina, perguntas de referência e procedimento de benchmark.
- [ ] **K1 · Base oficial.** Curar a primeira coleção local em pt-BR com fontes, licenças e verificação de integridade. Depende de K0 e da consolidação do núcleo.
- [ ] **K2 · Busca offline.** Entregar pesquisa textual com filtros, trecho, licença e origem. Depende de K1.
- [ ] **K3 · RAG local.** Comparar recuperação textual, semântica e híbrida. Avaliar geração local se houver ganho comprovado. Depende de K2 e dos controles de consulta e saída.
- [ ] **K4 · Personalização.** Importar Markdown/TXT e permitir desativar, excluir e exportar coleções. Depende de K2 e da validação do parser.
- [ ] **K5 · Atualizações.** Instalar pacotes assinados e recuperar falhas de ativação. Depende de K1/K2 e do mecanismo de confiança validado em `SEC-03`.
- [ ] **K6 · Integração com o scanner.** Consultar evidências autorizadas por sessão e objeto. Depende de K2, do contrato de evidência e dos controles aplicáveis de F3.
- [ ] **K7 · Grafo de conhecimento.** Consultar relações com fonte e versão. Depende de K2 e de um caso de descoberta comprovado. Vínculos com varreduras dependem de K6 e F3.
- [ ] **K8 · Ecossistema.** Avaliar compartilhamento de coleções e as condições de licenciamento e moderação para um catálogo. Depende de K4/K5 e da governança de distribuição.
