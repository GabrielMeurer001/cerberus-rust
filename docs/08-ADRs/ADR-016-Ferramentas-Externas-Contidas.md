---
id: ADR-016
title: Ferramentas externas contidas
status: provisorio
owner: seguranca
updated: 2026-11-19
---

# Ferramentas externas contidas

[Registro](Registro.md) · [ADR-009](ADR-009-Contencao-do-Worker.md) · [ADR-013](ADR-013-Leitura-de-7z-e-RAR.md) · [ADR-015](ADR-015-Classificador-Estatico.md) · [Camadas](../02-Pesquisa/Camadas-de-Deteccao.md) · [Plano](../07-Planejamento/Plano-Arquitetura-Hibrida.md)

**Contexto.** A [arquitetura híbrida](../03-Arquitetura/Arquitetura-Hibrida.md) prevê ferramentas de terceiros na camada 3 (DiE, capa, FLOSS) e na 4 (Speakeasy). O worker atual só executa o próprio binário, com um processo por job (`src/worker/sandbox.rs`), e o ADR-015 rejeitou levar um runtime Python para dentro dele. As ferramentas analisam entrada hostil e podem ter falhas de memória ou de parsing.

**Decisão provisória.**

- **Processo próprio por ferramenta, nunca dentro do worker de parsing.** O lançamento do sandbox passa a receber executável, argumentos em vetor (sem shell), nome do perfil e limite de processos. O worker atual vira um chamador desse caminho, sem mudar de comportamento.
- **Perfil AppContainer por ferramenta** (`Cerberus.Tool.<id>`), LPAC quando a ferramenta funcionar assim, sem capacidades e sem rede. ACE de leitura e execução só na pasta da ferramenta instalada. Job Object com memória, número de processos (2 para PyInstaller), prazo e encerramento da árvore. Ambiente mínimo, com `TEMP` e `TMP` na pasta privada do contêiner.
- **Entrada.** O núcleo copia os bytes do objeto para a pasta privada do contêiner da ferramenta, como no RAR (ADR-013), e apaga ao final, inclusive em erro. O original nunca é entregue por caminho nem alterado.
- **Saída.** stdout limitado (16 MiB provisório) e stderr limitado (64 KiB); JSON validado em Rust contra o esquema da versão fixada; truncado ou inválido vira estágio `failed` ([ADR-017](ADR-017-Risco-Confianca-Cobertura.md)), nunca "sem evidência".
- **Manifesto.** `tools/binarios/manifesto.json` com `tool_id`, `version`, `source_url`, `sha256`, `license`, `supported_formats`, `schema_version`, `timeout_ms`, `max_output_bytes` e `enabled`. O hash do executável é conferido antes de cada execução. Ferramenta nunca é instalada por instrução vinda de um arquivo analisado.
- **Instalação pelo usuário.** `cerberus tools install <id> <zip>` confere o SHA-256 do pacote oficial, extrai com proteção contra travessia de caminho para `%LOCALAPPDATA%\Cerberus\tools\<id>-<versão>\` e recusa divergência. As ferramentas não entram no pacote de release, então `REL-01` e o SBOM não mudam.
- **Efeito na decisão.** Toda ferramenta entra em shadow: evidência `Observation` ou `Inference` sem indicador, até medir FP nos corpora e no [Gaming Benchmark](../09-Experimentos/Gaming-Benchmark.md). Ferramenta ausente não impede a análise básica.
- **Ordem.** DiE primeiro (nativo, MIT). capa e FLOSS depois. Speakeasy como experimento. Ghidra e ILSpy só com ADR próprio, se a medição mostrar lacuna.
- **LIEF rejeitado.** O goblin continua como parser PE. LIEF traria uma biblioteca C++ pré-compilada baixada no build e um segundo parser divergente dentro do worker, sem ganho que o Authenticode do núcleo e o goblin não cubram.

**Alternativas.** Rodar ferramentas dentro do worker exigiria abrir o limite de processos e levar runtimes para a fronteira de parsing. Rodá-las sem contenção viola o ADR-009. Reimplementar DiE ou capa em Rust é inviável no prazo e perderia as regras mantidas pela comunidade.

**Resultado do EXP-08 (19/11/2026).** O DiE 4.0.0 não inicia em LPAC (`0xC0000022`) e funciona em AppContainer comum, com cerca de 1 s por arquivo. O manifesto registra `lpac: false` só para ele. O [EXP-08](../09-Experimentos/Ferramentas-Contidas.md) e o `T-TOOL-01` mostram que, mesmo fora do LPAC, a ferramenta não lê arquivo do usuário, não abre rede nem cria processo. A ACE na pasta da ferramenta é herdável, para as DLLs e o banco de assinaturas.

**Efeitos na máquina do usuário.** Perfil `Cerberus.Tool.die`, ACE de leitura e execução na pasta `%LOCALAPPDATA%\Cerberus\tools\die-4.0.0` e os arquivos instalados ali. `cerberus sandbox-reset` remove o perfil.

**Riscos aceitos.** O DiE roda em AppContainer comum, que ainda lê o que o sistema libera a "todos os pacotes de aplicativo". Ferramenta nova começa em LPAC e só sai dele com medição equivalente. Cada perfil novo é registrado na máquina do usuário e removido por `cerberus sandbox-reset`. Esquemas de saída mudam entre versões.

**Adendo de 20/11/2026 (H5, infraestrutura).** Cada entrada do manifesto declara o leitor da saída em `adapter` (`die`, `capa` ou `floss`; ausente, vale o `tool_id`) e pode pedir variáveis extras só da lista `ENV_ALLOWED` (hoje `FLOSS_CACHE_ENABLE`), sem nunca substituir o ambiente-base; o Windows já leva `TEMP`/`TMP` para a pasta do contêiner. O manifesto é recusado com prazo acima de 180 s, saída acima de 16 MiB, memória acima de 1 GiB ou mais de 2 processos (PyInstaller onefile se reexecuta uma vez). O capa vira evidência com regra, namespace e ATT&CK (até 500 capacidades); o FLOSS só com contagens de strings, porque o conteúdo vem do binário e pode carregar instruções (`LLM-01`). Nenhuma entrada real de capa ou FLOSS existe antes do download autorizado e do `TOOL-01` de cada uma.

**Verificação.** `T-TOOL-01` (contenção e limites), `T-TOOL-02` (instalação), `T-TOOL-03` (perfil completo sem mudança de avaliação), `T-DIE-01` (saída do DiE), `T-TOOL-05` (ambiente, adaptador e cotas), `T-CAPA-01` e `T-FLOSS-01` (leitores) e o [EXP-08](../09-Experimentos/Ferramentas-Contidas.md).

**Reavaliação.** Após o EXP-08, a cada nova ferramenta ou versão maior, ou se o Windows mudar o comportamento de perfis AppContainer.
