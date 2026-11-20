---
id: PESQ-CAMADAS
title: Pesquisa das camadas de detecção
status: vigente
owner: pesquisa
updated: 2026-11-20
---

# Pesquisa das camadas de detecção

[Arquitetura híbrida](../03-Arquitetura/Arquitetura-Hibrida.md) · [Tecnologias](Tecnologias.md) · [Modelos](Modelos-Especializados.md) · [ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md)

Consulta a fontes primárias em 19/11/2026: releases do GitHub, crates.io, NuGet, PyPI, Hugging Face e arXiv. Versão, licença e forma de distribuição são fatos documentados. Tempo e memória são estimativas, sem medição local. Itens que não foram confirmados estão marcados como **não verificado**. Nenhuma ferramenta foi instalada nem executada.

## Camada 3 · Engenharia reversa defensiva

| Ferramenta | Versão | Licença (código / regras) | Distribuição no Windows | Saída | Custo estimado | Decisão |
| --- | --- | --- | --- | --- | --- | --- |
| goblin | 0.10.7 | MIT | crate Rust puro, já usado | estruturas | baixo | **manter** como parser PE |
| LIEF | 1.0.0 no crates.io (docs mostram 2.0.0, divergência sem explicação) | Apache-2.0 | baixa `LIEF.lib` pré-compilada no build (`LIEF_RUST_PRECOMPILED` para offline); só x64/arm64 | estruturas | médio; superfície C++ | **rejeitar** |
| YARA-X | 1.23.0 | BSD-3-Clause (não reconferido) | crate, já usado | correspondências | baixo | **manter**; usar módulos `pe`, `dotnet` e `math` |
| Detect It Easy | 4.0.0 (05/11/2026) | MIT; banco no mesmo repositório, sem licença própria encontrada | zip portátil Qt5/Qt6 com pasta `db` | `diec -j`; esquema não documentado | segundos | **primeira ferramenta** |
| capa | 10.0.0 (16/10/2026) | Apache-2.0 / capa-rules Apache-2.0 | executável PyInstaller | `-j`, modelo de documento publicado | segundos a minutos; centenas de MB a mais de 1 GB | segunda leva |
| FLOSS | 3.2.0 (16/10/2026); 4.0.0 só alpha | Apache-2.0 | executável PyInstaller | `-j` | minutos e GBs na decodificação por emulação | segunda leva, só strings estáticas e de pilha no início |
| Ghidra | 12.2 (22/10/2026) | Apache-2.0 | zip; exige JDK 25 64 bits | nenhuma nativa; exige script próprio | 30 s a minutos; JVM de 1 a 4 GB | pesquisa, com gate |
| ilspycmd | 11.2.0 (27/10/2026) | MIT | ferramenta dotnet; exige SDK .NET 10 para instalar | só código C# | médio | pesquisa; YARA-X `dotnet` e capa vêm antes |

**Notas por ferramenta.**
- **LIEF.** O ganho sobre o goblin seria a verificação de Authenticode e recursos mais completos. O Authenticode já é verificado pelo Windows no núcleo (ADR-012), e recursos podem vir do goblin ou de leitura própria limitada. LIEF colocaria um parser C++ dentro do worker e um segundo parser divergente, exatamente o que o ADR-015 evitou para o vetor do ML.
- **DiE.** Nativo, sem Python. Fixar a versão: o JSON muda entre versões. Apontar `-D` para uma cópia do banco na pasta da ferramenta. Opções úteis: `-d` (profunda), `-u` (heurística), `-e` (entropia).
- **capa e FLOSS.** O PyInstaller onefile extrai dezenas de MB em `%TEMP%\_MEIxxxx` a cada execução e usa um processo filho. No contêiner, `TEMP` e `TMP` apontam para a pasta privada e o Job Object aceita dois processos. Nunca definir `CAPA_LOAD_VIV_WORKSPACE` nem `FLOSS_LOAD_VIV_WORKSPACE`: a 3.2.0 do FLOSS corrigiu execução de código por `.viv` adulterado. `FLOSS_CACHE_ENABLE=0` evita escrita em disco. Arquivos acima de 64 MB exigem `-L` no FLOSS. Se onefile (não verificado) for lento demais, compilar onedir a partir do código-fonte.
- **capa e .NET.** O capa analisa .NET e PE nativo. Para mods BepInEx, isso cobre capacidades sem descompilar.
- **Ghidra e ILSpy.** Trazem um runtime inteiro (JVM ou .NET) para dentro da fronteira, o que o ADR-015 rejeitou para Python no worker. Só entram se a medição da segunda leva mostrar lacuna que capa e YARA-X não cubram.
- **Sem port Rust do capa.** O YARA-X não executa regras do capa.

## Camada 4 · Emulação controlada

| Opção | Licença | Estado 2025–2026 | Cobertura da API Windows | Observação |
| --- | --- | --- | --- | --- |
| Speakeasy (Mandiant) | MIT | 2.0.0 em 17/11/2026, primeira estável desde 1.5.11 (2022) | cerca de 17 mil funções Win32/NT tipadas | Python ≥ 3.10 sobre Unicorn ≥ 2.1.4; TLS callbacks, DllMain, processos filhos, snapshot de código automodificável; JSON com `report.schema.json` (formato 7.0.0). A 2.0 removeu chaves de configuração e opções da 1.x. |
| mwemu (ex-scemu) | código GPLv3; módulos no crates.io e PyPI dizem MIT | 0.8.1 (dez/2025) | parcial, cerca de 339 instruções | única opção Rust nativa usável; a divergência de licença precisa ser resolvida antes |
| Qiling | GPL-2.0 (não verificado) | 1.4.11, ano não confirmado | PE x86/x64 | multiplataforma, mais pesado |
| Sogen | GPL-2.0 ou GPLv3 (fontes divergem) | ativo em 2026 | emulação por syscall | jovem demais |
| unipacker | GPL-2.0 | 1.0.8 (mai/2024) | só empacotadores conhecidos | lento, escopo estreito |
| dumpulator | BSL-1.0 | último push fev/2024 | exige minidump de processo real | não serve para análise estática |
| icicle-emu | MIT/Apache-2.0 | ativo | nenhuma camada Windows | exigiria escrever o Windows, ou seja, um emulador próprio |
| Triton | Apache-2.0 | sem release em 2025 | execução simbólica | útil para decodificar strings, não para desempacotar |
| Binee | não verificado | dormente desde 2023 | só 32 bits | descartado |

**Recomendação.** Avaliar primeiro o Speakeasy, como processo Python separado no mesmo caminho contido das ferramentas: LPAC sem rede, Job Object com memória, tempo de CPU e número de processos, sem volumes do host, bytes enviados por pipe e JSON validado contra o esquema. Configurar `limits.per_run_time` e limites de instruções. Tudo que ele devolver, inclusive dumps desempacotados, é não confiável e volta à camada 1 como objeto novo, com `parent_id` no original. Fixar uma 2.0.x depois de algumas semanas de estabilização. O mwemu fica como alternativa nativa depois de resolvida a licença.

### Speakeasy: disponibilidade e pré-requisitos (consulta de 20/11/2026)

Só metadados foram consultados: a API JSON do PyPI (`speakeasy-emulator` e dependências) e a API de releases do GitHub. Nenhum pacote foi baixado nem executado.

| Fato | Valor observado | Fonte |
| --- | --- | --- |
| Versões recentes | `2.0.0b8` (15/09), `2.0.0b9` (11/10), `2.0.0b10` e `2.0.0b11` (16/11), **`2.0.0` (17/11)** e **`2.1.0` (19/11/2026)** | PyPI e releases do GitHub |
| O que a 2.1.0 mudou | `pid` no topo do relatório (formato 7.1.0) e correção de breakpoints GDB de tipo 0. A nota diz que quem lê relatórios 2.0.0 não precisa mudar. | nota da release v2.1.0 |
| Licença e repositório | MIT; repositório não arquivado, 23 issues abertas, último push em 19/11/2026 | API do GitHub |
| Distribuição | wheel `py3-none-any` de 2,1 MB e sdist | PyPI |
| Requisitos | Python ≥ 3.10; `pefile`, `capstone`, `lznt1`, `unicorn` ≥ 2.1.4 e < 3, `pycryptodome`, `pydantic` ≥ 2.10, `rich` | `requires_dist` no PyPI |
| Wheels nativos no Windows x64 | `unicorn` 2.1.4, `capstone` 5.0.9, `pydantic-core` e `pycryptodome` têm wheel `win_amd64`; `pefile` é Python puro; **`lznt1` 0.2 só tem sdist** (se é Python puro ou exige compilador: **não verificado**) | PyPI |

**Leitura.** A série 2.x saiu do beta há três dias e já teve uma versão menor. A recomendação acima continua: fixar uma versão só depois de algumas semanas sem release corretiva. O alvo deixa de ser "2.0.x" e passa a ser **a 2.x mais recente com pelo menos quatro semanas sem correção**. O formato do relatório já mudou de 7.0.0 para 7.1.0, de modo aditivo. Por isso o adaptador valida o esquema da versão fixada e recusa um major desconhecido.

**Pré-requisitos para o experimento `EMU-01`:**
1. **Python embutível.** O pacote embutível de Python para Windows (`docs.python.org/3/using/windows.html`, seção *The embeddable package*) fica na pasta da ferramenta, instalado pelo usuário e fora do pacote da release. As dependências entram por `pip install --target` numa pasta própria, com hashes fixados. O `lznt1` precisa ser resolvido antes: confirmar se é Python puro ou pré-compilar o wheel.
2. **LPAC e Job Object.** Mesmo caminho contido das ferramentas do [ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md): AppContainer LPAC por ferramenta, limites de memória, tempo de CPU e número de processos, sem volumes do host e com o objeto copiado para a pasta privada.
3. **Sem rede.** Perfil sem a capacidade `internetClient`. O próprio emulador também não deve ter rede simulada que resolva para fora.
4. **Limites do emulador.** `limits.per_run_time` e limite de instruções fixados no manifesto da ferramenta.
5. **Dumps voltam à camada 1.** Todo dump desempacotado é um objeto novo e não confiável, com `parent_id` apontando para o original, e passa por hash, YARA-X e ML como qualquer entrada.
6. **Autorização de download.** Baixar Python, o wheel e as dependências depende do D12 do plano consolidado. Até lá, o `EMU-01` segue `BLOCKED`.

**Decisão registrada (20/11/2026): esperar.** Não montar o experimento agora. Reavaliar em 15/12/2026, quatro semanas depois da 2.0.0. Se não houver release corretiva até lá e o D12 estiver autorizado, fixar a 2.x da época e rodar o `EMU-01` com fixtures benignas empacotadas.

**Limites a registrar.** A emulação só cobre os caminhos exercitados até o limite. Proteções de jogos (anticheat, VM própria) costumam não executar em emulador. Isso não prova malware e não deve ser contornado. A camada é experimental até o `EMU-01`.

## Camada 5 · Análise dinâmica isolada

O CAPEv2 é uma plataforma com host de gerência e guests de análise. O Cerberus não o hospeda. O plano admite só importar relatórios gerados em laboratório dedicado, com autorização explícita por execução, VM descartável restaurada entre tarefas, sem LAN, credenciais, pastas compartilhadas nem área de transferência, e sem internet real por padrão. Um relatório mostra só o que foi observado naquele ambiente e intervalo; um evento ausente não exclui comportamento futuro. O gate é o P3 do [roadmap](../07-Planejamento/Roadmap.md): revisão de isolamento, testes com programas benignos, recuperação e política de contenção antes de qualquer amostra real.

## Camada 6 · LLM e GraphRAG

| Item | Estado | Uso no Cerberus |
| --- | --- | --- |
| Foundation-Sec-8B (Cisco, base Llama 3.1) | base em 28/04/2025, Instruct em 01/08/2025, Reasoning em jan/2026 | modelo já escolhido, via Ollama externo, Q4 na RTX 3060 Ti 8 GB |
| Llama-Primus (Trend Micro, 8B) e CyberPal 2.0 (IBM, 4–20B) | publicados | comparadores, se o Foundation-Sec falhar no benchmark do Knowledge |
| Defesas de injeção | CaMeL (LLM privilegiada e LLM em quarentena com capacidades) e os seis padrões de projeto | sem ferramentas, strings citadas como dado, saída nunca altera veredito nem relatório |
| LightRAG | sem resumos de comunidade, indexação incremental e mais barata | candidato para o K3 |
| Microsoft GraphRAG | resumos de comunidade, indexação cara; modelos locais tendem a gerar JSON quebrado | só se o LightRAG não bastar |

A camada pertence ao [Knowledge](../11-Knowledge/Roadmap.md) (K3 e K6). As tarefas previstas são correlacionar evidências, explicar capacidades, apontar contradições entre detectores, sugerir possível falso positivo e dizer quando a informação é insuficiente. Ela não classifica e não executa nada.

## Referências

- [DiE releases](https://github.com/horsicq/DIE-engine/releases) · [capa](https://github.com/mandiant/capa) · [capa-rules](https://github.com/mandiant/capa-rules) · [FLOSS](https://github.com/mandiant/flare-floss) · [Ghidra](https://github.com/NationalSecurityAgency/ghidra) · [ilspycmd](https://www.nuget.org/packages/ilspycmd) · [LIEF Rust](https://lief.re/doc/latest/api/rust/index.html) · [goblin](https://crates.io/crates/goblin) · [YARA-X](https://github.com/VirusTotal/yara-x)
- [Speakeasy](https://github.com/mandiant/speakeasy) · [speakeasy-emulator no PyPI](https://pypi.org/project/speakeasy-emulator/) · [Python embutível](https://docs.python.org/3/using/windows.html) · [mwemu](https://github.com/sha0coder/mwemu) · [Qiling](https://github.com/qilingframework/qiling) · [icicle-emu](https://github.com/icicle-emu/icicle-emu) · [Unicorn UAF em snapshot](https://security.snyk.io/vuln/SNYK-UNMANAGED-UNICORNENGINEUNICORN-9634282)
- [CAPEv2](https://github.com/kevoreilly/CAPEv2)
- [Foundation-Sec-8B](https://huggingface.co/fdtn-ai/Foundation-Sec-8B) · [CaMeL](https://arxiv.org/abs/2503.18813) · [Padrões contra injeção](https://simonwillison.net/2025/Jun/13/prompt-injection-design-patterns/)
