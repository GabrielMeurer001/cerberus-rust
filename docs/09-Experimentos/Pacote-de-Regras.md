---
id: EXP-04
title: Pacote base de regras e falsos positivos
status: vigente
owner: deteccao
updated: 2026-11-18
---

# Pacote base de regras e falsos positivos

[ADR-004](../08-ADRs/ADR-004-Evidencia-e-Cobertura.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md) · [Catálogo de testes](../06-Qualidade/Catalogo-de-Testes.md) · [EXP-01](Primeira-Fatia.md)

**Pergunta.** Um primeiro pacote de regras voltado às ameaças comuns em mods e instaladores de jogos evita falsos positivos em arquivos benignos difíceis?

**Pacote.** `rules/cerberus-base.yar`, regras originais, MIT OR Apache-2.0. Uso: `cerberus scan --rules rules/cerberus-base.yar --hashes <lista.json> <arquivo>`.

| ID | O que procura | Veredito | Restrição contra falso positivo |
| --- | --- | --- | --- |
| CRB-0001 | Nota de resgate: arquivos cifrados e pagamento | suspeito | frase de resgate e dois termos de pagamento |
| CRB-0002 | PowerShell com comando codificado em Base64 | suspeito | só fora de executáveis |
| CRB-0003 | Script que baixa e executa | suspeito | só fora de executáveis; download e execução juntos |
| CRB-0004 | Script desliga o Defender ou cria exclusão | suspeito | só fora de executáveis; nome da política exige comando de registro |
| CRB-0005 | Configuração de minerador | suspeito | pool stratum e parâmetro de minerador juntos |
| CRB-0006 | Ladrão de token do Discord | **ameaça** | caminho do leveldb, "discord" e webhook fixo, os três |
| CRB-0007 | Coleta de senhas de navegadores | suspeito | dois navegadores, dois arquivos de perfil e DPAPI |
| CRB-0008 | PE comprimido com UPX | suspeito | seção UPX0 ou UPX1 |
| CRB-0009 | PE com código cifrado e quase sem imports | suspeito | só seções **executáveis** com entropia ≥ 7,5 |

**Corpus benigno.** 4.843 arquivos distintos do nível superior de `C:\Windows\System32` (Windows 11 Pro 26200), registrados com `cerberus corpus init C:\Windows\System32 --depth 0`. Executáveis, DLLs, drivers, recursos e configurações. São benignos difíceis: muitos citam APIs de PowerShell, Defender e criptografia legitimamente.

## Resultado

| Rodada | Falsos positivos | Observação |
| --- | --- | --- |
| Primeira versão | 8 de 4.843 (0,17%) | CRB-0009 em 7 DLLs só de recursos ou microcódigo (entropia alta em seção **não executável**); CRB-0004 em `ctac.json`, configuração de telemetria que só nomeia `DisableAntiSpyware`. |
| Versão atual | **0 de 4.843** | Limite superior unilateral de 95%: 0,062%. Os 8 casos viraram negativos nomeados no `T-YARA-03`. |

Com a lista de hashes vazia e as regras (plano mínimo completo), a rodada final teve 4.522 "ausência de evidências detectadas" (leitura completa), 319 inconclusivos por formato não reconhecido e 2 por leitura parcial. Custo pelo worker contido: p50 de 43,8 ms e p95 de 66,1 ms por arquivo, pico de 146 MiB, 3,9 minutos no total. Rodada bruta em [system32-cerberus-base.json](baselines/EXP-04/system32-cerberus-base.json); ela registra só IDs, sem caminhos.

## Limites

- **`DET-02` passa só em parte.** O corpus é de um único fornecedor (Microsoft), sem jogos, mods nem instaladores de terceiros, e os arquivos não são independentes entre si. Falta o corpus local de mods do usuário.
- **Recall não medido (`DET-03` BLOCKED).** Não há corpus autorizado de amostras maliciosas; os positivos do `T-YARA-03` são sintéticos e só provam que cada regra dispara onde foi desenhada.
- **Assinatura de executáveis não é verificada.** Um PE assinado por editor confiável ainda pode cair em CRB-0008 ou CRB-0009.
- A rodada foi feita com o binário copiado para fora do repositório, por isso `git_commit` aparece como `unknown`. O código corresponde ao commit deste experimento.

**Próximo passo.** Registrar o corpus local de mods e instaladores (`cerberus corpus init <pasta>`) e repetir a medição com `cerberus eval --rules rules/cerberus-base.yar --hashes <lista.json>`.
