---
id: PLANO-HIBRIDA
title: Plano da arquitetura híbrida
status: planejado
owner: engenharia
updated: 2026-11-19
---

# Plano da arquitetura híbrida

[Roadmap](Roadmap.md) · [Arquitetura híbrida](../03-Arquitetura/Arquitetura-Hibrida.md) · [Camadas](../02-Pesquisa/Camadas-de-Deteccao.md) · [Modelos](../02-Pesquisa/Modelos-Especializados.md) · [Gaming Benchmark](../09-Experimentos/Gaming-Benchmark.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

**Objetivo.** Levar o Cerberus à [arquitetura híbrida](../03-Arquitetura/Arquitetura-Hibrida.md) em fatias pequenas, sem reestruturar o que existe e sem perder os treinos em andamento. Cada fatia tem entregável verificável, gate e reversão. Tudo aqui é opcional para o usuário e fica fora do pacote de release: F4 e F5 seguem sem depender destas fatias.

**Origem.** PDF "Binary Inspector" (Vol. 04) e brief do mantenedor de 19/11/2026, revisados contra o código.

## Fatias

| Fatia | Entrega | Dependência nova | Gate | Reversão |
| --- | --- | --- | --- | --- |
| **H0** | Documentação: arquitetura, pesquisas, ADR-016 a 018, EXP-09, critérios novos | nenhuma | `DOC-01` | reverter o commit |
| **H1** | Estrutura PE no relatório: entropia por seção (cálculo de `pe_features.rs` compartilhado), exports limitados, overlay, `is_dotnet`, cabeçalho Rich, recursos se o goblin expuser; códigos de anomalia (`section_beyond_eof`, `entry_outside_sections`, `writable_executable_section`, `high_entropy_section`, `overlay_present`) no `PeInfo`, fora da política; `Subject.stages` com estado tipado; contrato 0.9.0 aditivo; seções Estrutura e Etapas no Inspetor | nenhuma | `AR-01`, `DET-01`, `COV-01`; `eval compare` sem mudança de `Assessment` | campos opcionais; leitor 0.8.0 continua aceito |
| **H2** | Sandbox de ferramentas (perfil AppContainer por ferramenta) e DiE 4.0.0 em shadow; `cerberus tools install/list`; manifesto `tools/binarios/manifesto.json`; `scan --profile rapido|completo`. Começa pelo EXP-08: DiE dentro de LPAC; se falhar, AppContainer comum; se falhar, `unavailable`. **Entregue:** o DiE roda em AppContainer comum ([EXP-08](../09-Experimentos/Ferramentas-Contidas.md)) | DiE instalado pelo usuário, fora do release | `TOOL-01`, `SEC-01` repetido | perfil `rapido` é o padrão; remover a ferramenta não muda a análise básica |
| **H3** | Roteador determinístico e perfis inteligente e personalizado na política; perfis no desktop. **Entregue na CLI e no desktop** ([ADR-018](../08-ADRs/ADR-018-Roteamento-e-Fusao.md)); o desktop oferece rápido, inteligente e completo (`T-GUI-02`); personalizado fica na CLI | nenhuma | `COV-01`, `AR-01` | perfil `rapido` |
| **H4** | Fechar `ML-01..03` do G1; Detect Win32 (**entregue em shadow**, [EXP-10](../09-Experimentos/Modelo-Win32.md)) e .NET (**entregue em shadow**, [EXP-11](../09-Experimentos/Modelo-DotNet.md)); G2/G3 só com ganho pareado; calibração isotônica e faixa de revisão no manifesto (**entregue**, ainda `cerberus-lgbm/1` com campos opcionais); Venn–Abers e rejeição conformal; Gaming Benchmark v1 (rodadas 1 e 2 **entregues**; modelo .NET decide até suspeito em DLL .NET; rodada 3 com o winget **adiada** pelo dono, [EXP-09](../09-Experimentos/Gaming-Benchmark.md)) | extras do lab já previstos | `ML-01..03`, `GAME-01` | shadow mode |
| **H5** | capa e FLOSS contidos; regras YARA-X com módulo `dotnet` para mods; ferramentas em filhos de contêiner com cotas (500 artefatos, 1 GiB derivado, 16 MiB de saída, 180 s por arquivo, todos provisórios). **Infraestrutura entregue** (20/11/2026): leitor por `adapter`, ambiente permitido, cotas validadas, leitores de capa e FLOSS testados com a ferramenta falsa; regras `dotnet` entregues; faltam os binários reais e a medição | capa e FLOSS instalados pelo usuário | `TOOL-01`; ganho medido nos corpora | desligar no manifesto |
| **H6** | Experimento Structure; Fusion por stacking fora da amostra | nenhuma | `FUS-01`, `GAME-01` | modelo não carregado |
| **H7** | Emulação experimental com Speakeasy 2.0.x contido; dumps voltam à camada 1 | Speakeasy instalado pelo usuário | `EMU-01` | perfil explícito desligado |
| **H8** | LLM explicativa no Knowledge (K3/K6) | Ollama externo | `LLM-01` e critérios KN | desligada por padrão |
| **H9** | Importar relatórios CAPE de laboratório dedicado; Behavior e Graph se houver dados | nenhuma no produto | P3 e dados suficientes | não importar |

Ghidra e ILSpy ficam em pesquisa: entram só se a H5 mostrar lacuna que capa e YARA-X não cubram, com ADR próprio.

## Primeira fatia de código (H1)

- **Arquivos.** `src/domain/contract.rs` (`PeInfo`, `StageRecord`, `SCHEMA_VERSION` 0.9.0), `src/parsers/pe.rs`, função de entropia compartilhada com `src/parsers/pe_features.rs`, `docs/03-Arquitetura/Contratos.md`, `frontend/src/domain/contracts.ts` e o Inspetor.
- **Política.** `POLICY_VERSION` continua 0.5.0: nenhuma decisão muda.
- **Cuidado.** `frontend/src/domain/contracts.ts` tem alterações não commitadas de outra linha de trabalho. Ler o diff antes, editar por cima e commitar o frontend separado.

## Testes por fatia

| Área | Casos | Fatia |
| --- | --- | --- |
| Parser PE | entropia, exports, overlay, .NET, cada código de anomalia; fixtures sintéticas benignas; fuzzing repetido a cada mudança de parser ou protocolo | H1 |
| Contrato | round-trip 0.9.0; leitura de relatório 0.8.0; major diferente recusado | H1 |
| Sandbox de ferramenta | não lê o arquivo do usuário pelo caminho; não abre rede; morre no prazo com a árvore de processos; saída acima do limite vira `failed`; hash divergente impede execução; ausência vira `unavailable` e a análise segue; rascunho apagado em erro | H2, H5, H7 |
| Instalação | zip com hash errado recusado; entrada com `..` ou caminho absoluto recusada | H2 |
| Adaptadores | JSON gravado de cada versão fixada: resultado típico, vazio, truncado, campo desconhecido | H2, H5, H7 |
| Roteador | cada gatilho isolado; orçamento esgotado; ferramenta ausente; perfil personalizado | H3 |
| ML | goldens Python/Rust por modelo e calibrador; ausência de colunas; faixa de valores; abstenção fora do domínio | H4, H6 |
| Regressão | `cerberus eval compare` nos corpora de sistema e de mods: zero mudança de `Assessment` enquanto a fonte nova estiver em shadow | todas |
| LLM | corpus de strings com instruções; a resposta não altera relatório nem veredito | H8 |

Os IDs `T-ÁREA-NN` entram no [catálogo de testes](../06-Qualidade/Catalogo-de-Testes.md) junto com cada fatia.

## Riscos e critério de interrupção

- DiE pode não rodar em contêiner (Qt). O EXP-08 decide; sem contenção, a ferramenta fica `unavailable`, nunca roda aberta.
- Esquemas JSON de DiE e capa mudam entre versões: versão fixa e fixtures por versão.
- Speakeasy 2.0 saiu em 17/11/2026 e mudou a configuração e o relatório da 1.x: esperar uma 2.0.x.
- Interromper uma fatia se ela subir o FPR em qualquer categoria medida sem ganho correspondente, ou se exigir abrir a fronteira do LPAC.
