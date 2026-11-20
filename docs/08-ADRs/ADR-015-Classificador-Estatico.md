---
id: ADR-015
title: Classificador estático em shadow mode
status: provisorio
owner: deteccao
updated: 2026-11-19
---

# Classificador estático em shadow mode

[Registro](Registro.md) · [Roadmap](../07-Planejamento/Roadmap.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md) · [EXP-06](../09-Experimentos/Paridade-de-Features.md) · [EXP-07](../09-Experimentos/Modelos-Externos.md) · [ADR-004](ADR-004-Evidencia-e-Cobertura.md) · [ADR-009](ADR-009-Contencao-do-Worker.md)

**Contexto.** A P1 avalia se um classificador estático ganha recall sobre hash e YARA sem estourar o `DET-02`. Treinar exige um dataset grande com rótulos e um extrator de features igual no treino e no produto. O EMBER2024 publica features e rótulos de 3,2 milhões de arquivos, sem distribuir os binários. O vetor usado (EMBER v3, "thrember") é extraído em Python com o pefile, que não pode rodar dentro do worker contido.

**Decisão provisória.**

- **Dataset.** Só o EMBER2024 Win64 (520 mil de treino e 120 mil de teste, divididos por semana). BODMAS, SOREL-20M e MOTIF ficam fora até o baseline existir. Origem, licença e hashes ficam em `tools/ml/manifesto_ember2024.json`; os dados ficam fora do git.
- **Features em Rust.** `src/parsers/pe_features.rs` reproduz o layout EMBER v3 (2.568 colunas) direto dos bytes, com as regras do pefile 2024.8.26 (alinhamento, busca de seção, limites de imports e exports, overlay, cabeçalho Rich). Não usa o goblin, porque divergências de parser mudariam o vetor. Roda no worker contido (ADR-009), só quando o núcleo tem um modelo carregado.
- **Colunas ausentes.** Saem como `NaN` e o modelo é treinado sem elas. São 174 colunas: as 77 contagens de regex de strings, as relocações dinâmicas, as 8 de Authenticode (signify) e as 88 de avisos do pefile. A lista fica em `MISSING`, e `FEATURE_SCHEMA_VERSION` muda junto com qualquer coluna.
- **Paridade antes de treinar.** O vetor Rust precisa bater coluna a coluna com o extrator oficial em PEs benignos locais (`T-FEAT-04`, tolerância relativa de 1e-5). O resultado fica no [EXP-06](../09-Experimentos/Paridade-de-Features.md).
- **Integração.** O worker extrai o vetor de cada PE, inclusive dentro de contêineres, até 64 por arquivo selecionado, e o devolve fora do relatório (`Collected.features`). A validação da resposta recusa vetor não pedido, repetido, de objeto que não é PE ou com dimensão errada. O modelo roda no núcleo: o worker nunca recebe o modelo e não pode emitir `ml_score`. Vetor forjado por um worker comprometido só consegue baixar o score, o que no shadow mode não muda nada.
- **Formato do modelo.** Formato texto do LightGBM 4 (`booster.save_model`) mais um manifesto JSON (`cerberus-lgbm/1`) com nome, limiar, `feature_schema_version` e SHA-256 do arquivo do modelo, na mesma pasta. A CLI aceita `--model <manifesto.json>` em `scan` e `eval`; o desktop ainda não carrega modelo. A carga recusa esquema diferente, hash divergente, árvore categórica ou linear, filho fora de ordem e nó que use coluna de `MISSING`. Por isso o treino mantém as 2.568 colunas na mesma posição, com `NaN` nas ausentes, em vez de removê-las.
- **Modelo.** LightGBM só nas colunas reproduzidas. Calibração e limiares são escolhidos na validação, e o teste reservado é avaliado uma vez. A inferência é um avaliador de árvores em Rust, sem dependência nova; ONNX fica fora.
- **Modelos externos (adendo de 19/11/2026).** Modelos prontos ficam num registry (`lab/configs/external_models.json`), com revisão e SHA-256 fixos, licença e `training_scope`. Ficam em `models/external/<id>/`, fora do git, com o original intocado. Uma métrica de modelo externo só vale num conjunto sem nenhum SHA-256 em comum com o `training_scope` dele, e a trava em `lab/src/cerberus_lab/evaluation/leakage.py` recusa a avaliação quando há interseção. O split `test` fica selado até o G4. O EMBER2024 oficial viu todo o `Win64_train`, que contém os nossos splits de treino, validação, calibração e limiar. Por isso warm-start, destilação, fusão, calibração e limiar a partir dele ficam fora, e ele serve só de comparador no laboratório ([EXP-07](../09-Experimentos/Modelos-Externos.md)). Ele também não carrega no núcleo, porque usa colunas de `MISSING` e divisões categóricas. SOREL-20M (features EMBER v2) e MalwareNet (ONNX, licença dos pesos não confirmada) continuam fora.
- **Domínio PE32 (adendo de 19/11/2026, H4).** O manifesto declara `domain` (`pe64` por omissão, ou `pe32`). A CLI aceita um `--model` por domínio, e cada PE é pontuado pelo booster do seu domínio; dois modelos para o mesmo domínio são recusados. O segundo modelo é um LightGBM treinado no EMBER2024 Win32 com o mesmo vetor e a mesma divisão temporal ([EXP-10](../09-Experimentos/Modelo-Win32.md)). Ele também fica em shadow.
- **Domínio .NET (adendo de 19/11/2026, H4).** `domain` aceita também `dotnet`. PE com diretório CLR vai sempre para o booster `dotnet`, de 32 ou de 64 bits, porque o EMBER2024 separa .NET de Win32 e Win64. Sem esse booster, o PE .NET vira abstenção, e não cai no modelo nativo: no challenge .NET, o Win32 detecta 0,1% e o modelo .NET 60,2% ([EXP-11](../09-Experimentos/Modelo-DotNet.md)). Também fica em shadow.
- **Calibração e faixa de revisão (adendo de 19/11/2026, H4).** O manifesto aceita `calibration` (tabela isotônica `x`/`y` ajustada só no split de calibração) e `review_threshold` (início da faixa de revisão, em score cru, escolhido no split de limiar para deixar 1% dos maliciosos abaixo dele). `cerberus-lab calibrate` grava os dois sem retreinar: o booster e o SHA-256 não mudam. O núcleo recusa tabela não monótona, fora de [0, 1], com método diferente de `isotonic` ou faixa fora de (0, limiar), mostra a probabilidade calibrada na evidência e informa a faixa. A decisão continua em score cru, e o score segue em shadow. Faixas: G1 de 0,127 a 0,994; Win32 de 0,103 a 0,940. Nos benignos do EXP-09, 0,8% (G1) e 0,6% (Win32) dos arquivos caem na faixa.
- **Grupos proibidos e coortes (adendo de 19/11/2026, H4).** No protocolo temporal, são proibidos entre splits: o mesmo SHA-256, semana de treino posterior à avaliação, rótulo desconhecido ou conflitante e linha sem proveniência. Família e TLSH iguais a uma amostra do treino são permitidos, porque o modelo em produção também viu o passado (TESSERACT, C1), e viram coortes de `ML-02`. `ML-01` e `ML-03` passaram para os três modelos ([EXP-12](../09-Experimentos/Fechamento-ML.md)).
- **Braço sem ML de `ML-02` (adendo de 19/11/2026, H4).** O dono decidiu medir `ML-02` com o braço "sem ML" como "nenhuma detecção" nos vetores do EMBER2024, porque hashes e YARA leem bytes e o projeto não guarda malware. O ganho medido superestima o ganho sobre as regras e não pode ser citado assim. O protocolo foi commitado antes da abertura única do teste selado ([EXP-13](../09-Experimentos/Protocolo-ML-02.md)). Resultado: `ML-01` a `ML-03` passaram para os três modelos. O ML continua em shadow, porque `GAME-01`, bloqueante para efeito de fonte nova, ainda falha por grupo de produto nos três.
- **Modelo .NET decide em DLL .NET (adendo de 20/11/2026, H4).** O dono decidiu tirar do shadow o booster .NET que passou no `GAME-01` em mods: 3.175 pacotes Thunderstore independentes, 0 FP, limite de 0,094% ([EXP-09](../09-Experimentos/Gaming-Benchmark.md), rodada 2). O núcleo não sabe o que é um mod. O recorte que a política usa é o que os dados sustentam: DLL .NET, que é como os mods chegam. Nas rodadas 1 e 2, DLLs .NET tiveram 0 FP em 26.487 arquivos e 4.113 grupos. O único FP .NET é um executável (`hydra-epic-process.exe`). Regras, em `policy::ml_decides` (política 0.7.0, contrato 0.10.0):
  - o motor marca score no limiar ou acima com `ml_above_threshold` e o resto com `ml_score`;
  - a política leva o objeto a `Suspicious` só se o score acima do limiar vier de um booster listado em `VALIDATED_ML`, com o SHA-256 que passou no `GAME-01`, e o PE for DLL .NET;
  - retreino muda o hash e volta ao shadow até nova validação;
  - executável .NET, PE nativo, faixa de revisão e abstenção continuam em shadow;
  - o ML nunca passa de `Suspicious` nem rebaixa hash ou YARA, e não entra no plano mínimo.

  **Riscos aceitos:**
  - DLLs .NET fora de mods (aplicativos, Windows, jogos) tiveram 0 FP, mas sem volume próprio para o limite de 0,1% por categoria;
  - a validação usou um único repositório de mods (Thunderstore, quase todo BepInEx);
  - mod malicioso com score abaixo do limiar passa como antes: a promoção só acrescenta alertas.

  A regressão do `cerberus eval` com os três modelos não mudou nenhuma avaliação nos 3.157 arquivos do corpus de mods do EXP-05 nem nos 1.886 PEs de jogos do EXP-09 (`T-POL-05`).
- **Shadow mode.** O score entra no relatório como `Inference` e não muda o `Assessment` até `ML-01` a `ML-03` passarem. Depois disso, o ML sozinho chega no máximo a `Suspicious`: nunca a `ThreatIdentified` e nunca rebaixa hash ou YARA. PE de 32 bits (fora do domínio do Win64), PE que o goblin não leu ou sem vetor vira abstenção, nunca score. Esquema divergente impede o modelo de carregar. A abstenção é uma observação sem indicador, e não uma lacuna: enquanto o modelo não entra no plano mínimo, ele não faz parte da cobertura, e uma lacuna mudaria o `read_status`. Política 0.5.0 e contrato 0.8.0 (indicador `ml_score`).

**Alternativas.** Embutir Python e o pefile no worker garante paridade, mas leva um runtime inteiro para dentro da fronteira contida. Usar o goblin já presente é mais barato, mas diverge do pefile em casos que mudam o vetor. Usar só features próprias impede aproveitar os rótulos do EMBER2024.

**Riscos aceitos.**
- **Paridade amostral.** A paridade vale nos PEs medidos, que são todos benignos. PEs malformados de malware podem divergir do pefile, e isso não tem como ser medido aqui, porque o EMBER2024 não distribui binários. Mitigações: `T-FEAT-05` (entrada corrompida não derruba) e, no shadow mode, comparar a distribuição dos scores com a do teste do EMBER2024.
- **Soma em float32.** `np.sum` acima de 128 elementos não é reproduzido bit a bit. Isso só afeta a normalização dos histogramas e fica abaixo da tolerância (atalho registrado no código).
- **Tabela de ordinais.** A tabela de ordinais do pefile (MIT) foi gerada para `src/parsers/pe_ordinals.rs` por `tools/ml/gerar_ordinais.py`.
- **Licença do dataset.** A licença dos dados do EMBER2024 precisa estar confirmada no manifesto antes de distribuir um modelo treinado com eles.

- **Calibração só informativa.** A probabilidade calibrada aparece na evidência, mas limiar e faixa continuam em score cru. Venn–Abers e rejeição conformal ficam para quando o ML puder influenciar a avaliação.

**Verificação.** `T-FEAT-01` a `T-FEAT-05`, o EXP-06, `T-INF-01` a `T-INF-08` (o avaliador bate com o LightGBM 4.7.0 em 1e-12 num modelo sintético; o score no worker real não muda avaliação nem motores aplicados) e `T-POL-03`. Para fechar a P1 faltam `ML-01` (leakage e proveniência), `ML-02` (ganho de recall com FPR fixo) e `ML-03` (reprodução, latência e memória).
