---
id: CATALOGO-TESTES
title: Catálogo de testes
status: vigente
owner: qualidade
updated: 2026-11-19
---

# Catálogo de testes

[Portal](../00-Inicio/Home.md) · [Aceite](Criterios-de-Aceite.md) · [Skill de testes](../../.agents/skills/cerberus-test-design/SKILL.md)

Cada teste tem um propósito e cresce por casos. Antes de criar um ID, procure aqui um propósito que já cubra o comportamento. Níveis: N0 contrato, N1 formato válido, N2 entrada quebrada e limites, N3 CLI ponta a ponta, N4 worker e isolamento, N5 corpus no ledger. Status: `active`, `planned`, `retired`.

| ID | Nível | Propósito | Critério | Fixtures | Casos | Status |
| --- | --- | --- | --- | --- | --- | --- |
| T-CTR-01 | N0 | O relatório sobrevive a serialização e leitura sem perder campos, inclusive estrutura PE e estágios da 0.9.0. | AR-01 | geradas no teste | 4 | active |
| T-CTR-02 | N0 | Relatório com versão major incompatível é recusado com erro explícito; minor anterior continua legível. | AR-01 | geradas no teste | 4 | active |
| T-POL-01 | N0 | Classificação respeita cobertura e plano mínimo; indicadores maliciosos (hash ou regra) e padrões suspeitos valem com leitura parcial; benigno é só contexto; empacotamento vira contexto só com assinatura válida do mesmo objeto, que nunca rebaixa ameaça nem suspeita comum. | DET-01 | geradas no teste | 15 | active |
| T-POL-02 | N0 | Ameaça ou suspeita interna propaga a contêineres e ancestrais pela maior gravidade, sem atingir irmãos nem outros arquivos. | DET-01 | árvore sintética | 5 | active |
| T-POL-03 | N0 | Score do classificador (`ml_score`) em shadow não muda a avaliação, não completa o plano mínimo, não rebaixa regra maliciosa e fica nas referências do finding. | DET-01 | geradas no teste | 4 | active |
| T-HIST-01 | N1 | Porta do histórico grava e relê relatórios, é idempotente para o mesmo conteúdo, recusa conflito e relatório inconsistente sem gravar, busca por hash e pagina em ordem estável; a mesma tabela roda na memória e no SQLite, com conteúdo igual após reabrir. | DB-01 | relatórios sintéticos no teste, SQLite em pasta temporária | 23 | active |
| T-HIST-02 | N2 | Esquema SQLite efetivo só tem tabelas e índices sem regra (ADR-001), a FK rejeita, registro corrompido não volta e abrir recusa versão futura e banco alheio. | DB-01 | SQLite em pasta temporária | 7 | active |
| T-HIST-03 | N2 | Processo morto no meio do lote ou logo após o commit deixa o banco íntegro com o lote inteiro ou nada, sem linhas órfãs; as colunas batem com o JSON gravado e o lote perdido pode ser regravado. O auxiliar `t_hist_03_auxiliar_processo_filho` só age quando chamado pelo teste. | DB-02, AR-04 | lote sintético de 100 mil objetos, SQLite em pasta temporária, processo filho | 4 | active |
| T-SIG-01 | N4 | Assinatura Authenticode do arquivo selecionado é verificada no núcleo (válida, sem assinatura, alterada depois de assinada) e, ponta a ponta com o worker, rebaixa empacotamento só no PE assinado e não verifica arquivo que não é PE. | DET-02, SEC-01 | cópia temporária de binário da Microsoft com assinatura embutida, PE sintético, regra sintética | 8 | active |
| T-HIST-04 | N2 | Sem espaço (`SQLITE_FULL` via `max_page_count`), a gravação falha sem gravar parte do lote, os dados anteriores e a integridade ficam intactos, e o mesmo lote entra inteiro quando há espaço de novo. | DB-02 | lote sintético de 100 mil objetos, SQLite em pasta temporária | 5 | active |
| T-HASH-01 | N1 | Lista válida gera evidência com indicador, origem e versão só quando o SHA-256 bate, inclusive em maiúsculas. | DET-01 | listas sintéticas | 5 | active |
| T-HASH-02 | N2 | Lista inválida (JSON, hash, veredito, conflito, nome, campo extra) recusa a configuração inteira. | DET-01, SEC-01 | listas sintéticas | 7 | active |
| T-YARA-01 | N1 | Regras casam por objeto (arquivo e entradas de ZIP), com veredito pelos metadados, motor registrado e identificador derivado das fontes. | DET-01 | regras e conteúdos sintéticos | 5 | active |
| T-YARA-02 | N2 | Regras inválidas recusam o conjunto inteiro e casamentos por objeto ficam limitados. | DET-01, SEC-01 | regras sintéticas | 4 | active |
| T-YARA-03 | N2 | Pacote base `cerberus-base` casa a regra esperada em positivos sintéticos e nada em negativos parciais nem nos falsos positivos já medidos. | DET-01, DET-02 | `rules/cerberus-base.yar`, textos e PEs sintéticos | 21 | active |
| T-CLI-01 | N3 | `cerberus scan` produz JSON válido com identidade, formato e status por arquivo, inclusive com vários processos simultâneos preparando o worker contido. | AR-01, DET-01, SEC-01 | geradas no teste | 7 | active |
| T-CLI-02 | N3 | `cerberus eval` grava rodadas sem sobrescrever e `eval compare` sinaliza regressão pelo código de saída. | PERF-01 | `corpus/manifest.json` sintético | 5 | active |
| T-CLI-03 | N3 | `scan --hashes` marca arquivo, entrada de ZIP e o ZIP; `corpus init` e `eval --hashes` contam falsos positivos; lista inválida sai com 2. | DET-01, DET-02 | arquivos e lista sintéticos em pasta temporária | 8 | active |
| T-CLI-04 | N3 | `scan --rules` casa no worker contido, propaga suspeita ao ZIP, fecha o plano mínimo em PE completo e mantém formato desconhecido inconclusivo. | DET-01, SEC-01 | regras, PE e ZIP sintéticos | 6 | active |
| T-CLI-05 | N3 | `scan --history` grava e `history show/list/hash` devolvem o mesmo relatório, o resumo e onde o hash apareceu; consulta nunca cria banco e falha do histórico não suprime o relatório. | AR-01, DB-01 | ZIP sintético e SQLite em pasta temporária | 9 | active |
| T-SZ-01 | N2 | 7z é lido em memória pelo `sevenz-rust2` com o orçamento do ZIP: PE e texto, 7z dentro de ZIP, entrada e número de entradas acima do orçamento, truncado e nome repetido, e a mesma árvore pelo worker. | DET-01, SEC-01 | 7z sintéticos gerados no teste | 7 | active |
| T-RAR-01 | N2 | RAR é extraído pelo UnRAR com o orçamento do ZIP: PE e texto, RAR dentro de ZIP, nome repetido, entrada acima do orçamento, CRC errado e truncado; sem extrator vira lacuna; pelo worker em LPAC usa a pasta privada do AppContainer, e o rascunho é apagado. | DET-01, SEC-01 | RAR 5 sintético (store) montado no teste | 9 | active |
| T-GUI-01 | N3 | O shell desktop usa os mesmos motores da CLI (identificador do pacote de regras e lista de hashes) e recusa seleção vazia; aceita só ID de análise no formato do núcleo; grava no histórico local de forma idempotente, com as contagens da lista. Fica em `frontend/src-tauri` e roda com `cargo test` lá. | AR-01, DET-01, DB-01 | pacote base embutido, lista vazia, SQLite temporário | 6 | active |
| T-PE-01 | N1 | PE válido tem cabeçalhos, seções e imports reconhecidos. | DET-01 | PE mínimo sintético e binário do próprio Cerberus | 3 | active |
| T-PE-02 | N2 | PE truncado, inconsistente ou acima do orçamento gera status de leitura e lacuna, nunca pânico. | SEC-01, DET-01 | PE mínimo sintético corrompido e binário do próprio Cerberus | 5 | active |
| T-PE-03 | N1 | A estrutura PE do relatório traz entropia por seção, overlay (com e sem só assinatura), .NET, cabeçalho Rich e cada código de anomalia, sem anomalia falsa no PE mínimo nem no binário do Cerberus. | DET-01, COV-01 | PE mínimo sintético alterado e binário do próprio Cerberus | 10 | active |
| T-FEAT-01 | N1 | Vetor EMBER v3 tem 2.568 colunas, `NaN` exatamente nas faixas declaradas em `MISSING` e o grupo `general` esperado. | ML-03 | PE mínimo sintético e binário do próprio Cerberus | 2 | active |
| T-FEAT-02 | N1 | Entrada que o pefile recusaria (vazia, texto, MZ truncado, sem assinatura PE) gera abstenção, nunca vetor. | ML-02 | bytes sintéticos | 4 | active |
| T-FEAT-03 | N1 | Duas extrações do mesmo arquivo são idênticas bit a bit. | ML-03 | binário do próprio Cerberus | 1 | active |
| T-FEAT-04 | N3 | Vetor Rust bate com o extrator oficial do EMBER2024 em todas as colunas reproduzidas. Roda sob demanda (`--ignored`), com o JSONL do oráculo. | ML-03 | PEs benignos locais ([EXP-06](../09-Experimentos/Paridade-de-Features.md)) | 2044 | active |
| T-FEAT-05 | N2 | Truncamento e bytes trocados nos cabeçalhos nunca derrubam o extrator. | SEC-01 | começo do binário do próprio Cerberus, mutações determinísticas | 1500 | active |
| T-INF-01 | N1 | Avaliador de árvores em Rust dá a mesma probabilidade que o LightGBM (diferença ≤ 1e-12), com `NaN`, zeros e `NaN` em coluna sem `NaN` no treino. | ML-03 | modelo sintético em `tests/fixtures/ml` (`tools/ml/gerar_fixture_modelo.py`) | 80 | active |
| T-INF-02 | N1 | Modelo inválido é recusado: coluna de `MISSING`, ciclo, decisão categórica, folha fora do intervalo, hash divergente, outro esquema, outra dimensão, multiclasse, arquivo truncado e `booster_file` com caminho. | SEC-01 | modelos gerados no teste | 10 | active |
| T-INF-03 | N1 | Valor ausente segue a regra do LightGBM para `missing_type` None, Zero e NaN, com default à esquerda e à direita. | ML-03 | árvore de 3 folhas gerada no teste | 9 | active |
| T-INF-04 | N1 | Score só para PE32+ com vetor; PE de 32 bits, PE não lido e PE sem vetor viram abstenção; não PE não gera evidência. | ML-02 | objetos sintéticos | 5 | active |
| T-INF-05 | N1 | Resposta do worker só traz vetor pedido, de PE conhecido, sem repetição e na dimensão do esquema. | SEC-01 | ZIP com PE mínimo, respostas adulteradas | 4 | active |
| T-INF-06 | N2 | No worker contido, o score aparece no PE e no PE dentro do ZIP, o vetor não vaza no relatório e avaliação e motores aplicados ficam iguais aos de sem modelo. | DET-01 | binário do próprio Cerberus, ZIP e texto | 3 | active |
| T-COV-01 | N2 | Estágios opcionais (`ml`, `signature`) têm estado explícito registrado pelo núcleo: desligado sem modelo, concluído com modelo, não aplicável sem empacotamento, ausente em objeto não PE, sempre com motivo. | COV-01 | binário do próprio Cerberus, PE mínimo, texto e modelo sintético | 8 | active |
| T-ZIP-01 | N1 | ZIP válido tem entradas enumeradas em memória, sem gravar em disco, com IDs distintos (inclusive nomes repetidos) e formato de cada entrada. | DET-01 | ZIPs montados no teste e binário do próprio Cerberus | 4 | active |
| T-ZIP-02 | N2 | ZIP quebrado, cifrado, ZIP64, com método não suportado ou registro central ilegível gera status de leitura e lacuna. | SEC-01, DET-01 | ZIPs montados e corrompidos no teste | 7 | active |
| T-ZIP-03 | N2 | Aninhamento, expansão e número de entradas respeitam orçamento; pai agrega lacunas dos filhos. | AR-02, DET-01 | ZIPs aninhados e bomba de zeros montados no teste | 5 | active |
| T-WRK-01 | N4 | Worker respeita prazo, limite de memória e processo único (sem filhos), registra pico de memória e o núcleo não trava. | SEC-01, AR-02 | gatilhos de falha só em build de desenvolvimento; texto inerte | 4 | active |
| T-WRK-02 | N4 | Falha, resposta inválida ou forjada do worker fica restrita ao item; hash do topo vem do núcleo e os itens seguintes continuam. | SEC-01, AR-01 | gatilhos de falha só em build de desenvolvimento; texto e ZIP vazio | 5 | active |
| T-WRK-03 | N4 | Worker no AppContainer em LPAC não lê o arquivo pelo caminho, nem o liberado a todos os pacotes, não escreve na pasta do usuário e não conecta à rede local. | SEC-01 | gatilhos de falha só em build de desenvolvimento; porta local aberta pelo teste; ACL aplicada com `icacls` | 4 | active |
| T-EVAL-01 | N5 | Comparação entre rodadas aponta exatamente os casos que mudaram, com regressão, melhoria, adicionados e removidos, sem confundir ruído de memória e latência com mudança. | PERF-01 | corpus sintético em pasta temporária | 8 | active |
| T-EVAL-02 | N5 | `corpus init` registra arquivos por SHA-256 sem copiar, deduplica cópias, mantém IDs `C-LOC` estáveis e respeita `--depth`. | DET-02 | pasta temporária com arquivos sintéticos | 4 | active |
| T-EVAL-03 | N5 | `eval import` grava rodadas num banco de engenharia que devolve exatamente o JSON do ledger (mesma comparação), é idempotente, recusa conflito, caso repetido e versão incompatível sem gravar, tem esquema só estrutural, não se mistura com o histórico do produto e não devolve rodada corrompida. | DB-01 | corpus sintético em pasta temporária, SQLite de engenharia | 11 | active |
| T-FUZ-01 | N2 | Parser mantém invariantes de árvore, lacuna, hash e orçamento sob mutação determinística de PE, ZIP, 7z e RAR (este pelo UnRAR). | SEC-01, DET-01 | PE, ZIP, 7z e RAR montados no teste, 12.200 mutações | 7 | active |
| T-FUZ-02 | N2 | Validação da resposta do worker recusa adulterações dirigidas (inclusive motor, indicador de hash, assinatura e estágio forjados) e só aceita árvore do pedido sob mutação do JSON. | SEC-01, AR-01 | resposta legítima montada no teste, 3.000 mutações | 11 | active |
