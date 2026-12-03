---
id: ADR-008
title: Ledger de avaliação de engenharia
status: provisorio
owner: engenharia
updated: 2026-11-18
---

# Ledger de avaliação de engenharia

[Registro](Registro.md) · [ADR-003](ADR-003-Persistencia-e-Grafo.md) · [Catálogo de testes](../06-Qualidade/Catalogo-de-Testes.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

**Contexto.** Cada mudança em parser, orçamento, regra ou política precisa mostrar se melhorou ou piorou o resultado sobre um conjunto fixo de arquivos. O histórico do produto, com banco e grafo, só chega na F3. Sem medição desde a F1, `PERF-01`, `DET-02` e `DET-03` não teriam baseline.

**Decisão provisória.** Um ledger em arquivos, separado do histórico do produto. `cerberus eval <manifesto>` executa o corpus e grava uma rodada JSON em `runs/`, sem sobrescrever rodadas anteriores. A rodada registra versão da ferramenta, esquema, política, commit e estado do Git, máquina, orçamentos, hash do manifesto e, por caso, esperado, obtido, acerto e duração. O resumo traz acertos, cobertura (objetos completos sobre objetos examinados), inconclusivas, falsos positivos, falsos negativos, lacunas, p50, p95 e tempo total. `cerberus eval compare A B` mostra a variação de cada métrica, lista os casos que mudaram com regressões primeiro e sai com código 1 em regressão: caso que deixou de bater, aumento de falsos positivos ou p95 mais de 15% pior e acima de 5 ms, avaliado só com 20 casos ou mais, porque em corpus menor o p95 oscila até 2× entre rodadas iguais ([EXP-01](../09-Experimentos/Primeira-Fatia.md)). Variação só no pico de memória não marca caso como mudado.

**Corpus.** Casos usam IDs `C-<ÁREA>-<NN>` com o vocabulário do catálogo. `corpus/manifest.json` contém apenas arquivos sintéticos e inertes versionados em `corpus/synthetic/`. Arquivos reais de mods, jogos e instaladores ficam onde estão: `cerberus corpus init <pasta> --label benign --origin <texto>` grava em `corpus/local/manifest.json` (fora do Git) caminho, rótulo, origem e SHA-256 de cada arquivo, com IDs `C-LOC-NNNN` estáveis entre execuções, ignorando links e junções e contando cópias de um mesmo hash uma única vez. `cerberus eval` aceita `--hashes` para medir falsos positivos com listas reais. Binários de terceiros nunca entram no repositório.

**Alternativas e custos.** Usar o banco da F3 adiaria a medição e misturaria dados de engenharia com dados do usuário. Scripts avulsos dariam métricas divergentes entre fases. O ledger em JSON não oferece consulta relacional nem retenção automática; a pasta `runs/` é descartável e baselines aprovadas são copiadas para `docs/09-Experimentos/`.

**Limites atuais.** O pico de memória por caso vem do Job Object do worker (F1b) e entra no resumo e na comparação, com regressão acima de 15% e de 16 MiB; execução no próprio processo não mede memória. Comparação entre manifestos diferentes é permitida, com aviso. Rótulos `malicious` só com corpus autorizado e fora do repositório.

**Banco de engenharia (F3.6, 2026-11-18).** A separação continua: as rodadas nunca entram no histórico do produto. `cerberus eval import <banco.sqlite> <rodada.json>...` copia rodadas para um SQLite de engenharia à parte (sugestão: `runs/ledger.sqlite`, fora do Git), para consulta por caso ao longo do tempo e como fixture de paridade. O JSON segue como registro. O banco guarda o JSON canônico com SHA-256 conferido na leitura, mais `run_cases` como cópia estrutural. A importação é idempotente para o mesmo conteúdo e recusa o mesmo `run_id` com outro conteúdo, caso repetido e `ledger_version` incompatível, tudo decidido em Rust ([ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md)). O histórico do produto e o banco de engenharia recusam abrir um ao outro. Teste: `T-EVAL-03`.

**Reavaliação.** Revisar quando a F3 trouxer persistência, ao trocar a contenção do worker (AppContainer) ou quando o volume de rodadas exigir consulta.
