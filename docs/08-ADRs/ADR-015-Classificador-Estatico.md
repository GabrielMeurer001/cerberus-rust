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
- **Shadow mode.** O score entra no relatório como `Inference` e não muda o `Assessment` até `ML-01` a `ML-03` passarem. Depois disso, o ML sozinho chega no máximo a `Suspicious`: nunca a `ThreatIdentified` e nunca rebaixa hash ou YARA. PE de 32 bits (fora do domínio do Win64), PE que o goblin não leu ou sem vetor vira abstenção, nunca score. Esquema divergente impede o modelo de carregar. A abstenção é uma observação sem indicador, e não uma lacuna: enquanto o modelo não entra no plano mínimo, ele não faz parte da cobertura, e uma lacuna mudaria o `read_status`. Política 0.5.0 e contrato 0.8.0 (indicador `ml_score`).

**Alternativas.** Embutir Python e o pefile no worker garante paridade, mas leva um runtime inteiro para dentro da fronteira contida. Usar o goblin já presente é mais barato, mas diverge do pefile em casos que mudam o vetor. Usar só features próprias impede aproveitar os rótulos do EMBER2024.

**Riscos aceitos.**
- **Paridade amostral.** A paridade vale nos PEs medidos, que são todos benignos. PEs malformados de malware podem divergir do pefile, e isso não tem como ser medido aqui, porque o EMBER2024 não distribui binários. Mitigações: `T-FEAT-05` (entrada corrompida não derruba) e, no shadow mode, comparar a distribuição dos scores com a do teste do EMBER2024.
- **Soma em float32.** `np.sum` acima de 128 elementos não é reproduzido bit a bit. Isso só afeta a normalização dos histogramas e fica abaixo da tolerância (atalho registrado no código).
- **Tabela de ordinais.** A tabela de ordinais do pefile (MIT) foi gerada para `src/parsers/pe_ordinals.rs` por `tools/ml/gerar_ordinais.py`.
- **Licença do dataset.** A licença dos dados do EMBER2024 precisa estar confirmada no manifesto antes de distribuir um modelo treinado com eles.

- **Sem calibração.** O score é a probabilidade crua do LightGBM. A calibração isotônica entra com o modelo treinado, no manifesto.

**Verificação.** `T-FEAT-01` a `T-FEAT-05`, o EXP-06, `T-INF-01` a `T-INF-07` (o avaliador bate com o LightGBM 4.7.0 em 1e-12 num modelo sintético; o score no worker real não muda avaliação nem motores aplicados) e `T-POL-03`. Para fechar a P1 faltam `ML-01` (leakage e proveniência), `ML-02` (ganho de recall com FPR fixo) e `ML-03` (reprodução, latência e memória).
