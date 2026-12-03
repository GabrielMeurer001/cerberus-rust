---
id: EXP-12
title: Fechamento de ML-01 e ML-03 para os classificadores estáticos
status: vigente
owner: deteccao
updated: 2026-11-19
---

# Fechamento de ML-01 e ML-03 para os classificadores estáticos

[ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md) · [EXP-06](Paridade-de-Features.md) · [EXP-10](Modelo-Win32.md) · [EXP-11](Modelo-DotNet.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

**Pergunta.** Os três modelos em shadow (G1 Win64, Win32 e .NET) cumprem a auditoria de vazamento (`ML-01`) e a reprodução e o custo (`ML-03`)? E o que falta para `ML-02`?

**Resultado.** `ML-01` e `ML-03` passam nos três modelos. `ML-02` continua `BLOCKED`, por um motivo de método descrito no fim.

## ML-01 · vazamento, similaridade e proveniência

`cerberus-lab audit-similarity --splits-dir <splits>` lê só metadados e o campo `tlsh` dos zips, na posição registrada de cada linha. Nenhuma matriz de features é lida e nenhum score do split `test` é calculado.

**Grupos proibidos**, definidos no código da auditoria antes da primeira execução:
- o mesmo SHA-256 em dois splits;
- semana do treino posterior a qualquer semana de avaliação;
- rótulo desconhecido ou conflitante mantido;
- linha sem proveniência completa (zip, membro, linha, SHA-256, semana e rótulo).

**Família e TLSH iguais a uma amostra do treino não são proibidos** no protocolo temporal: em produção, o modelo também já terá visto o passado. Essa é a restrição C1 do TESSERACT; reamostrar para eliminar famílias conhecidas mediria outro cenário. Elas viram coortes pré-especificadas para `ML-02`. A decisão está no [ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md).

| Subconjunto | Linhas | Grupos proibidos | Proveniência | Maliciosos do teste com família vista no treino | TLSH igual a uma amostra do treino (teste) |
| --- | ---: | --- | --- | --- | --- |
| Win64 (G1) | 639.993 | 0 | 100% | 96,8% (de 47.271 com família) | 0,035% (42) |
| Win32 | 1.919.994 | 0 | 100% | 98,5% (de 159.911) | 0,055% (197) |
| Dot_Net | 319.953 | 0 | 100% | 97,2% (de 25.185) | 0,043% (26) |

- Em todos os splits de avaliação, famílias novas ficam entre 0,5% e 5,4% dos maliciosos com família.
- TLSH igual com rótulo oposto no treino aparece em no máximo 2 linhas por split, um sinal de ruído de rótulo pequeno demais para mudar métricas. As contagens ficam no relatório.
- A trava contra o treino de modelos externos (`training_scope`) já existia; os três modelos próprios declaram o seu escopo no manifesto.
- O relatório fica em `corpus/local/ember2024/<splits>/similarity_audit.json`, fora do git.

**Limites.** O TLSH foi comparado por igualdade de digest, não por distância. Quase-duplicatas com distância pequena e digest diferente não foram contadas. Os benignos do EMBER2024 não trazem produto nem versão; o agrupamento por versão próxima só existe no Gaming Benchmark do [EXP-09](Gaming-Benchmark.md).

## ML-03 · reprodução, latência e memória

As tolerâncias são as já registradas no catálogo antes desta fatia: igualdade com tolerância relativa de 1e-5 nas colunas reproduzidas (`T-FEAT-04`) e diferença de score de até 1e-12 (`T-INF-01`). O overhead de latência segue a meta provisória do critério (p95 até 20%).

| Item | Medição | Resultado |
| --- | --- | --- |
| Features: Rust contra o extrator oficial | 1.371 PEs do oráculo do EXP-06 ainda iguais no disco, 300 PEs das pastas do .NET Framework e os 60 maiores PEs do Gaming Benchmark (17 a 60 MB) | 0 divergências |
| Inferência: avaliador Rust contra o LightGBM | 20.000 vetores do split de limiar de cada modelo | 60.000 de 60.000 scores idênticos bit a bit; 0 decisões diferentes |
| Treino com a mesma semente | o modelo .NET retreinado do zero | booster com o mesmo SHA-256 (`023ec91b…`) |
| Digest | carga do manifesto | o núcleo recusa booster com SHA-256 diferente do manifesto (`T-INF-02`) |
| Latência | `cerberus eval` nos 1.886 PEs do EXP-09, 4 pares alternados sem e com os três modelos | p95 de 88,6 para 95,9 ms (+8%, pior par +19%); p50 +2%; total +5% |
| Memória | pico do processo e do worker | núcleo de 137 para 144 MB; worker de 98 para 102 MiB |

**A latência estourou na primeira medição.** O p95 subia 58%, e o custo era todo da extração de features nos PEs grandes (250 ms num PE de 60 MB). Duas mudanças, sem alterar nenhum valor do vetor:
- Contagem de bytes em quatro tabelas, compartilhada entre a entropia geral e o histograma. No histograma de entropia, cada bloco de 1.024 bytes é contado uma vez, porque cada janela de 2.048 bytes é a soma de dois blocos. A extração caiu para metade, e o p95 passou a +35%.
- No worker, o vetor é calculado numa thread com escopo enquanto o YARA e o leitor PE leem os mesmos bytes. O resultado é juntado no mesmo ponto de antes, então a ordem do relatório não muda. Assim o p95 chegou aos +8% da tabela.

Duas tentativas de acelerar a contagem de strings (`split` por não imprimível e máscara de 64 bits) ficaram mais lentas que o laço original e foram descartadas: o custo está nas fronteiras entre sequências, que não dá para prever.

**Correções que saíram da medição:**
- O histograma de bytes acumulava em `f32`, que satura em 2^24 ocorrências do mesmo byte. O extrator oficial conta em inteiro e converte no fim. A contagem agora é inteira (`T-FEAT-06`); nenhum PE dos oráculos chegava ao limite.
- O `T-FEAT-04` comparava o vetor antigo do oráculo com arquivos que o Windows atualizou depois. 671 dos 2.042 arquivos do oráculo do EXP-06 tinham mudado e apareciam como divergência. O teste agora confere o SHA-256 gravado no oráculo e conta esses arquivos à parte.

## ML-02 · por que continua bloqueado

O critério pede comparação pareada **sem ML e com ML**, ao mesmo teto de FPR, em teste cego. Dois pontos impedem fechá-lo agora:

1. **O braço "sem ML" não pode ser medido em malware.** Sem ML, o Cerberus detecta por lista de hashes e pelas regras YARA, que leem bytes. O EMBER2024 só traz vetores de features, e o projeto não guarda binários maliciosos. A recall das regras no teste é desconhecida, e o ganho do ML sobre elas não tem limite inferior calculável.
2. **O teste selado só abre uma vez.** As coortes (famílias novas e conhecidas, TLSH igual ao treino, semana, PE nativo e .NET) estão definidas acima. O protocolo completo precisa ser registrado antes da abertura.

O lado dos benignos, que é o risco maior de pôr o ML na avaliação, já está medido em binários reais no EXP-09, EXP-10 e EXP-11. Com o teto em `Suspicious`, os falsos positivos do ML viram suspeitos, nunca ameaça, e `DET-02` (alerta forte) não muda.

**Caminhos possíveis:**
- **(a) Redefinir o braço "sem ML"** como "nenhuma detecção" no conjunto de vetores, com a limitação declarada de que isso superestima o ganho. Depois, abrir o teste selado uma vez, com o protocolo e as coortes registrados antes.
- **(b) Manter bloqueado** até existir um laboratório isolado com binários maliciosos (P3), onde as regras possam rodar no mesmo conjunto.

## Leitura e limites

- `ML-01` e `ML-03` valem para os três modelos e para o código desta fatia. Retreino, novo subconjunto ou mudança no extrator exigem repetir a auditoria, a paridade e a latência.
- A medição de latência usou uma máquina com 24 CPUs e só o corpus de jogos. Em máquina com poucos núcleos, a thread extra ajuda menos.
- Os modelos continuam em shadow até `ML-02`.
