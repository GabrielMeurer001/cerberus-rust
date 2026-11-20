---
id: PESQ-ML
title: Protocolo de avaliação de machine learning
status: provisorio
owner: pesquisa
updated: 2026-11-17
---

# Protocolo de avaliação de machine learning

[Mapa](../00-Inicio/Mapa-do-Conhecimento.md) · [Critérios](../06-Qualidade/Criterios-de-Aceite.md)

## Hipóteses em ordem de custo

1. Características tabulares de PE com esquema determinístico. Comparar regras sem ML, modelo linear e boosting LightGBM/XGBoost sob o mesmo orçamento de FPR. Entropia, assinatura e imports são atributos, com influência dependente da distribuição.
2. Sequências de bytes, truncamento e janela de leitura. MalConv e MalConv2 são referências de pesquisa. O custo de bytes brutos e a dificuldade de generalização justificam adiar.
3. Composição por pacote, sequências de eventos, detecção de anomalias e modelos híbridos. Exigem relações/sensores com cobertura demonstrável e superação de uma agregação ou regra transparente. O grafo de evidências, por si, não justifica GNN. [MalConv](https://arxiv.org/abs/1710.09435) · [MalConv2](https://github.com/FutureComputing4AI/MalConv2).

## Dados e rótulos

| Fonte consultada em 17/11/2026 | Tipo e hipótese de uso |
| --- | --- |
| [EMBER original](https://github.com/elastic/ember) e [artigo](https://arxiv.org/abs/1804.04637) | Características de PE, rótulos e extratores para conjuntos históricos 2017/2018. Fixar versão do esquema, parser e extractor. |
| [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) | Características/rótulos em múltiplos formatos, famílias e comportamentos quando disponíveis. Benchmark com tarefas e cortes. Confirmar licenças e acesso por subconjunto antes de uso. |
| [SOREL-20M](https://registry.opendata.aws/sorel-20m/) | Características, metadados e subconjunto de binários modificados. Estudar documentação e termos. A avaliação inicial trabalha com características e rótulos permitidos. |
| Corpus benigno do público | Jogos autorizados, mods, launchers, utilitários, ferramentas Ren’Py, instaladores empacotados, ferramentas de desenvolvimento e uso administrativo. Manifesto com origem, licença, família/projeto, motivo do rótulo e cobertura. |

A coleta local guarda feedback como contestação sem força de rótulo. Exportação exige consentimento por finalidade e minimização. Rótulos externos têm origem e incerteza registradas. Só adjudicação independente incorpora exemplos exportados. Versione manifesto, licença, hash de features, schema, versões de bibliotecas e treinamento. Evite retenção de caminhos, nomes de usuários e dados sensíveis na exportação. Mantenha auditoria da decisão de inclusão.

## Experimento e decisão

Agrupe hashes exatos, variantes próximas e versões do mesmo software, campanha ou família antes de dividir. Separe janelas cronológicas de treino, calibração e teste cego. Mantenha também teste de famílias não vistas, dados benignos difíceis e outra fonte independente. Isole versões aparentemente duplicadas do treino e do teste. Exclua hash, origem de coleta e outros campos que revelem o rótulo. Documente dados rotulados como incertos e tratamento de desbalanceamento. Preserve a janela cega para a comparação final.

Meça matriz de confusão, precision, recall, F1, FPR, FNR, curva PR/AUPRC e calibração. Informe intervalos, denominadores e estratos por família, formato, compilador/empacotador, assinatura, software legítimo de jogo e período. Compare a mesma política de abstenção e o mesmo corpus para baseline e intervenção. Publique cobertura, taxa de abstenção e métricas sobre casos elegíveis e universo total. Relate latência p50/p95 de extração e inferência, CPU e pico de RAM em Windows. Fixe limiar por calibração antes de abrir o teste cego. Decida com custo de falso positivo por volume e estrato. Faça ablação para medir o ganho sobre baseline sem ML.

Use shadow mode local. Modelo versionado e assinado registra versão, score e limitações. Atribuição de feature pode apoiar depuração. Revisões de empacotamento e atribuição de modelo são evidência de limites experimentais das abordagens estudadas. Acurácia alta, sem comparação cega com o baseline, é insuficiente para aceite. [Estudo NDSS sobre empacotamento](https://www.ndss-symposium.org/ndss-paper/when-malware-is-packin-heat-limits-of-machine-learning-classifiers-based-on-static-analysis-features/) · [Preprint sobre limitações de SHAP](https://arxiv.org/abs/2609.04626).
