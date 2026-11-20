---
id: PESQ-MODELOS
title: Modelos especializados, dados e falsos positivos
status: vigente
owner: deteccao
updated: 2026-11-19
---

# Modelos especializados, dados e falsos positivos

[Arquitetura híbrida](../03-Arquitetura/Arquitetura-Hibrida.md) · [ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md) · [EXP-07](../09-Experimentos/Modelos-Externos.md) · [Gaming Benchmark](../09-Experimentos/Gaming-Benchmark.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

O brief propõe sete modelos (Detect, Packed, Structure, Capability, Behavior, Graph, Fusion). Esta nota decide quais precisam mesmo ser treinados. A regra é: **não treinar modelo quando uma ferramenta determinística resolve**, e não treinar com rótulos inadequados. Um modelo que identifica proteção não identifica malware: executável protegido não é necessariamente malicioso.

## 1. Estado do ML (19/11/2026)

| Item | Valor | Fonte |
| --- | --- | --- |
| Modelo | G1 LightGBM, 1.053 árvores, colunas EMBER v3 reproduzidas em Rust | `models/lgbm-ember2024-g1/` |
| Validação (8 semanas, 40 mil + 40 mil) | PR-AUC 0,999; TPR 92,4% a FPR 0,1%; TPR 79,4% a FPR 0,01% | `g1_report.json` |
| Split de limiar (calibrado) | TPR 83,9% a FPR 0,1%; faixa de revisão de 10% entre 0,17 e 0,992 | `g1_report.json` |
| Benignos locais (2.044) | 2 acima do limiar (0,098%) | EXP-06 e `g1_report.json` |
| Challenge set Win64 (814 evasivos) | 7,0% no limiar operacional; empata com o EMBER oficial a ≥ 0,99 | [EXP-07](../09-Experimentos/Modelos-Externos.md) |
| Em execução | A3/A4 (`train-variants`): ablação das 174 colunas e hiperparâmetros oficiais | `lab/README.md` |
| Gates | `ML-01` a `ML-03` BLOCKED | [Aceite](../06-Qualidade/Criterios-de-Aceite.md) |

A distância entre 92,4% na validação e 7% no challenge é o dado mais importante: o modelo generaliza bem no tempo e mal para malware evasivo. O artigo do EMBER2024 relata o mesmo (PR-AUC de 0,465 no challenge Win64 contra 0,997 no teste temporal). A meta de recall acima de 95% a FPR abaixo de 0,1% fica registrada como **meta de pesquisa**, não como expectativa.

## 2. Decisão por modelo

| Modelo proposto | Sobreposição | Decisão | Por quê |
| --- | --- | --- | --- |
| **Detect** | é o G1 | **evoluir** | Fechar `ML-01..03`; acrescentar domínios Win32 e .NET; G2 e G3 só com ganho pareado. |
| **Packed** | DiE, entropia, regras CRB_0008/0009 | **não treinar agora** | Os rótulos `packer` e `file_property` do EMBER2024 só existem para maliciosos (benignos ficam zerados, porque vêm do ClarAVy sobre rótulos de AV). Um modelo treinado assim aprende "empacotado = malicioso", o oposto do que se quer. O roteamento usa regras determinísticas. Reavaliar quando o Gaming Benchmark tiver benignos empacotados rotulados pelo DiE. |
| **Structure** | códigos de anomalia determinísticos (H1) | **experimento** | Detecção de anomalia em benignos Win64 do EMBER2024 (features já disponíveis). Só fica se superar os códigos determinísticos sem subir o FPR por categoria; jogos protegidos são estruturalmente anômalos. |
| **Capability** | capa | **não treinar agora** | O capa já é determinístico e explicável. O EMBER2024-capa só tem maliciosos, é por função e tem 23,8 GB. Um modelo que imita o capa a partir do PE só faria sentido para roteamento rápido, e exigiria rótulos de benignos. Nenhum trabalho publicado prevê capacidades capa a partir de features estáticas. |
| **Behavior** | — | **adiar** | Depende de telemetria autorizada (P3). Capacidade estática não é comportamento observado. |
| **Graph** | grafo não materializado (ADR-003) | **adiar** | Primeiro estatísticas tabulares do grafo de artefatos; GNN (G6) só depois, contra essa baseline. |
| **Fusion** | política em Rust | **adiar o treino** | Precisa de dois ou mais detectores próprios calibrados com previsões fora da amostra na mesma população. Até lá a fusão é a política determinística ([ADR-018](../08-ADRs/ADR-018-Roteamento-e-Fusao.md)). |

Resultado: no curto prazo, **nenhum modelo novo é treinado**. O trabalho de ML é fechar o Detect, ampliar o domínio e preparar os dados que permitiriam Structure e Fusion.

## 3. Metodologia por modelo

| Modelo | Tarefa | Entrada | Rótulos | Baseline e candidatos | Calibração e incerteza | Avaliação |
| --- | --- | --- | --- | --- | --- | --- |
| Detect Win64 | binária | EMBER v3 reproduzido (2.394 colunas úteis) | `label` do EMBER2024 | G1 (LR, RF, LightGBM); G2 XGBoost/CatBoost; G3 MLP | isotônica hoje; comparar Venn–Abers; rejeição conformal para "inconclusivo" | TPR a 0,1% e 0,01%, PR-AUC, Brier, challenge, benignos locais, Gaming Benchmark |
| Detect Win32 | binária | mesmo vetor | `label` do EMBER2024 Win32 | LightGBM com os hiperparâmetros do G1 | igual | igual, com o PE32 do EXP-06 e do Gaming Benchmark |
| Detect .NET | binária | vetor v3 (verificar paridade no subconjunto .NET antes) | `label` do EMBER2024 .NET | LightGBM | igual | challenge .NET; mods BepInEx do corpus local |
| Structure | anomalia | grupos estruturais do vetor (cabeçalho, seções, imports, data directories) | só benignos | Isolation Forest (100–300 árvores, `max_samples` 256–4096) e LOF; comparar com os códigos determinísticos | limiar por quantil em benignos de validação | FPR por categoria no Gaming Benchmark; recall nos maliciosos só como sinal secundário |
| Fusion | binária | scores calibrados fora da amostra + máscaras de ausência + estados de cobertura | `label` | regressão logística calibrada; LightGBM pequeno como concorrente | Venn–Abers | ganho sobre o melhor detector isolado ao mesmo FPR (`FUS-01`) |

**Regras comuns.**
- Splits temporais congelados (36 + 8 + 4 + 4 + 12 semanas, `lab/configs/splits_win64.json`); o teste fica selado até a escolha final; o challenge set é reservado a avaliação independente e cada uso é registrado.
- Todos os derivados de uma mesma raiz ficam no mesmo split. Deduplicar por SHA-256 e, no Gaming Benchmark, por produto e versão.
- Optuna só depois da baseline, com orçamento fixo e só nos splits de validação. MLflow continua registrando tudo (`lab/mlflow.db`).
- **Rótulo desconhecido não é negativo.** Usar máscara de loss ou excluir da avaliação.
- Nenhum rótulo, hash, decisão de AV ou identidade de dataset entra como feature do modelo que os prevê.
- Nenhum modelo é promovido só por accuracy: registrar custo, qualidade por classe e generalização em arquivos inéditos.

**Transfer learning, warm-start e destilação.** Com o EMBER oficial, ficam rejeitados pelo [EXP-07](../09-Experimentos/Modelos-Externos.md): ele viu todos os nossos splits fora do teste. Entre modelos próprios são permitidos, desde que o professor não tenha visto os splits de seleção do aluno (por exemplo, destilar um ensemble G2/G3 num LightGBM menor para latência).

**Exportação.** LightGBM em texto no avaliador Rust existente. MLP e GNN exigiriam ONNX e o crate `ort`; essa dependência só entra se G3 ou G6 mostrarem ganho que pague o custo de distribuição.

## 4. Datasets

| Dataset | Features | Binários | Licença | Uso no Cerberus |
| --- | --- | --- | --- | --- |
| EMBER2024 | v3 (2.568); Win32, Win64, .NET, APK, ELF, PDF; set/2023 a dez/2024 | não distribuídos | Apache-2.0 | base atual (Win64); próximos: Win32 e .NET |
| EMBER2024 challenge | v3; 6.315 maliciosos não detectados no dia zero | não | Apache-2.0 | reservado para robustez |
| EMBER2024-capa | por função: `sha256`, endereço, rótulos capa, bytes, disassembly; 16,36 milhões de funções | não | Apache-2.0 | pesquisa de capacidades; só maliciosos |
| SOREL-20M | EMBER v2 (2.381) e metadados do pefile | ~10 milhões de maliciosos desarmados; sem benignos | código Apache-2.0; dados com termos próprios (não lidos) | fora: v2 não mapeia para v3 |
| BODMAS | v2 (LIEF 0.9.0), 57 mil maliciosos e 77 mil benignos, 581 famílias | maliciosos sob pedido | sem licença formal | fora pelo mesmo motivo |
| MOTIF | EMBER v2 e 3.095 binários desarmados, 454 famílias com verdade de relatório | sim, desarmados | artigo CC BY-NC-ND (repositório não verificado) | candidato futuro para famílias, com reextração |
| Gaming Benchmark | v3 extraído localmente | não guardados | por fonte | FPR por categoria ([EXP-09](../09-Experimentos/Gaming-Benchmark.md)) |

Reextrair SOREL, BODMAS ou MOTIF com o extrator Rust exige guardar malware e mascarar `Machine` e `Subsystem`, zerados pelo desarme, para o modelo não aprender o próprio desarme. Fica fora enquanto houver alternativa com features prontas.

## 5. Falsos positivos

Jogos legítimos têm entropia alta, ofuscação, compactação, falta de assinatura, rede, acesso a memória, criação de processos e serviços (anticheats). **Nenhuma dessas características isolada vira ameaça.** Controles:

1. **FPR por categoria** (jogo, launcher, anticheat, instalador, engine, DLL, empacotado, protegido, mod), não só global (`GAME-01`).
2. **Volume suficiente.** Com zero falsos positivos em n benignos independentes, o limite superior unilateral de 95% é cerca de 3/n. Demonstrar FPR ≤ 0,1% exige cerca de 3 mil benignos independentes por estrato; ≤ 0,01% exige cerca de 30 mil. Versões próximas do mesmo produto contam como uma amostra para esse fim.
3. **Teto do ML.** O ML e a fusão chegam no máximo a `Suspicious`; ameaça exige hash ou regra maliciosa.
4. **Assinatura válida é contexto** que rebaixa padrões de empacotamento (política 0.6.0), nunca veredito.
5. **Faixa inconclusiva** entre dois limiares, mais rejeição conformal quando a previsão está fora do domínio.
6. **Shadow antes de efeito**: toda fonte nova (DiE, capa, Structure) entra sem indicador até medir FP no corpus de sistema, de mods e no Gaming Benchmark.
7. **Nenhuma quarentena automática** baseada em score experimental, empacotamento, falta de assinatura ou LLM.

## 6. Métricas e aceite

TPR a FPR de 0,1% e de 0,01%, precision, recall, PR-AUC, calibração (Brier, log loss, diagrama de confiabilidade), FPR por categoria com limite de 95%, desempenho em semanas inéditas, recall no challenge, latência p50/p95 e memória. Os critérios ficam em [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md): `ML-01` a `ML-03`, `GAME-01` e `FUS-01`.

## Referências

- [EMBER2024, artigo](https://arxiv.org/abs/2506.05074) e [repositório](https://github.com/FutureComputing4AI/EMBER2024) · [EMBER2024-capa](https://huggingface.co/datasets/joyce8/EMBER2024-capa)
- [SOREL-20M](https://github.com/sophos/SOREL-20M) · [BODMAS](https://whyisyoung.github.io/BODMAS/) · [MOTIF](https://github.com/boozallen/MOTIF)
- Arp et al., [Dos and Don'ts of ML in Computer Security](https://www.usenix.org/conference/usenixsecurity22/presentation/arp), USENIX Security 2022
- Pendlebury et al., [TESSERACT](https://arxiv.org/abs/2402.01359) (versão estendida, 2024)
- Barbero et al., [Transcending Transcend](https://arxiv.org/abs/2010.03856), IEEE S&P 2022 (rejeição conformal)
- Vovk et al., [Venn–Abers predictors](https://proceedings.nips.cc/paper_files/paper/2015/file/a9a1d5317a33ae8cef33961c34144f84-Paper.pdf), NeurIPS 2015
- Galdames et al., [fusão Dempster–Shafer para malware](https://mdpi.com/2227-7390/13/16/2677), 2025 (assume fontes independentes)
- [Regra de três](https://en.wikipedia.org/wiki/Rule_of_three_(statistics))
