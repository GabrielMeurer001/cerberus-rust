---
id: PESQ-CAMADAS
title: Pesquisa das camadas de detecção
status: vigente
owner: pesquisa
updated: 2026-11-19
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
- [Speakeasy](https://github.com/mandiant/speakeasy) · [mwemu](https://github.com/sha0coder/mwemu) · [Qiling](https://github.com/qilingframework/qiling) · [icicle-emu](https://github.com/icicle-emu/icicle-emu) · [Unicorn UAF em snapshot](https://security.snyk.io/vuln/SNYK-UNMANAGED-UNICORNENGINEUNICORN-9634282)
- [CAPEv2](https://github.com/kevoreilly/CAPEv2)
- [Foundation-Sec-8B](https://huggingface.co/fdtn-ai/Foundation-Sec-8B) · [CaMeL](https://arxiv.org/abs/2503.18813) · [Padrões contra injeção](https://simonwillison.net/2025/Jun/13/prompt-injection-design-patterns/)
