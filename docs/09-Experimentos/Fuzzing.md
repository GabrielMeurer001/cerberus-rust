---
id: EXP-03
title: Fuzzing do parser e da fronteira do worker
status: vigente
owner: seguranca
updated: 2026-11-18
---

# Fuzzing do parser e da fronteira do worker

[EXP-01](Primeira-Fatia.md) · [ADR-009](../08-ADRs/ADR-009-Contencao-do-Worker.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md) · [Catálogo de testes](../06-Qualidade/Catalogo-de-Testes.md)

**Pergunta.** O parser (formato, PE, ZIP aninhado) e a validação da resposta do worker resistem a entradas arbitrárias sem pânico e sem violar as invariantes do relatório?

**Alvos.** `fuzz/fuzz_targets/parse_object.rs` passa bytes arbitrários por `analyze_object` com orçamento pequeno (1 MiB de parsing, 4 MiB de expansão, 64 entradas, 3 níveis) e exige `check_parser_invariants`. `fuzz/fuzz_targets/worker_response.rs` passa bytes arbitrários por `parse_response` e, quando a resposta é aceita, exige árvore sob o pedido, hash e localizador do topo vindos do núcleo. As invariantes estão em `src/parsers/mod.rs` e também protegem a validação real do worker, que passou a recusar objeto incompleto sem lacuna.

**Seeds.** `fuzz/seeds/parse_object`: PE mínimo, PE truncado, ZIP vazio, ZIP com PE, ZIP aninhado e texto, todos sintéticos e inertes. `fuzz/seeds/worker_response`: uma resposta legítima de ZIP aninhado. O corpus gerado e os artefatos ficam fora do Git.

## Como reproduzir

Pré-requisitos: toolchain `nightly`, `cargo install cargo-fuzz` e a pasta da DLL do AddressSanitizer do MSVC no `PATH` (`...\VC\Tools\MSVC\<versão>\bin\Hostx64\x64`). Sem ela o alvo morre com `0xc0000135`.

```powershell
cd fuzz
cargo +nightly fuzz run parse_object corpus/parse_object seeds/parse_object -- -max_total_time=600 -max_len=65536 -rss_limit_mb=2048 -print_final_stats=1
cargo +nightly fuzz run worker_response corpus/worker_response seeds/worker_response -- -max_total_time=600 -max_len=65536 -rss_limit_mb=2048 -print_final_stats=1
```

## Resultado (2026-11-18)

| Campo | Preenchimento |
| --- | --- |
| Critério | `SEC-01` (fuzzing de parser e contrato). Código após `7248a7f` com as invariantes deste experimento. |
| Ambiente | Windows 11 Pro 10.0.26200, Ryzen 9 5900X, rustc nightly, cargo-fuzz 0.13.2, libFuzzer com AddressSanitizer. |
| Método | 10 minutos por alvo, em paralelo, a partir das seeds acima. |
| `parse_object` | 1.217.822 execuções (≈ 2.000/s), cobertura de 2.396 para 3.404 arestas, 1.053 entradas no corpus, pico de 325 MiB, **zero falhas**. |
| `worker_response` | 3.309.214 execuções (≈ 5.500/s), cobertura de 489 para 2.232 arestas, 2.262 entradas no corpus, pico de 746 MiB, **zero falhas**. |
| Versão no CI | `T-FUZ-01` (9.200 mutações determinísticas de PE e ZIP) e `T-FUZ-02` (6 adulterações dirigidas e 3.000 mutações do JSON) rodam em toda execução de `cargo test`. |
| Limitações | Sessões curtas para padrões de fuzzing. O alvo não cobre o protocolo de entrada do worker (o núcleo é a origem confiável) nem a interface de linha de comando. Sem fuzzing contínuo no CI, porque libFuzzer com ASan exige nightly e a DLL do MSVC. |

## Sessão longa (2026-11-18, tarde)

Mesmo método, **2 horas por alvo**, a partir do corpus acumulado na primeira sessão. O `worker_response` foi compilado com o contrato 0.6.0 (indicadores `packing_pattern` e `valid_signature`). O `parse_object` compilou antes dessa mudança; o parser não mudou entre as duas versões.

| Alvo | Execuções | Cobertura (arestas) | Corpus | Pico | Falhas |
| --- | --- | --- | --- | --- | --- |
| `parse_object` | 15.952.677 (≈ 2.200/s) | 3.404 → 4.048 | 1.531 entradas | 349 MiB | **zero** |
| `worker_response` | 16.551.302 (≈ 2.300/s) | 2.232 → 3.134 | 3.617 entradas | 726 MiB | **zero** |

Nenhum artefato em `fuzz/artifacts`. A primeira tentativa do `worker_response` não rodou: compilou no meio de uma alteração do crate e foi relançada. Continua valendo o limite da seção anterior: libFuzzer com ASan no Windows não roda no CI, então o fuzzing contínuo fica para antes do lançamento (F5).

## 7z e RAR (ADR-013)

**libFuzzer: BLOCKED para 7z.** O `sevenz-rust2` declara `crate-type = ["cdylib", "rlib"]`. O Cargo compila também a DLL da dependência, e o link dela quebra com o `/include:main` que o libFuzzer exige no Windows. Contornar exigiria copiar a crate para o repositório. O alvo `parse_object` roda sem o extrator de RAR, então o UnRAR também não passa pelo libFuzzer aqui.

**No lugar:** o `T-FUZ-01` ganhou 2.000 mutações de 7z e 1.000 de RAR, estas passando pelo UnRAR de verdade, e roda em todo `cargo test`: zero violações de invariante e zero quedas. Isso é mutação determinística, não fuzzing guiado por cobertura.

**Conclusão.** Na matriz registrada, `SEC-01` passa: contenção de recursos, processos, disco e rede ([ADR-009](../08-ADRs/ADR-009-Contencao-do-Worker.md)) e fuzzing sem falhas. A análise de arquivos desconhecidos fica liberada para uso local pela CLI, sempre pelo worker contido. Repetir o fuzzing a cada mudança de parser ou de protocolo e ampliar a duração antes da distribuição pública (F5).
