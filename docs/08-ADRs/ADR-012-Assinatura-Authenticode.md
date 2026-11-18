---
id: ADR-012
title: Assinatura Authenticode verificada no núcleo
status: provisorio
owner: seguranca
updated: 2026-11-18
---

# Assinatura Authenticode verificada no núcleo

[Registro](Registro.md) · [ADR-004](ADR-004-Evidencia-e-Cobertura.md) · [ADR-009](ADR-009-Contencao-do-Worker.md) · [Pacote de regras](../09-Experimentos/Pacote-de-Regras.md)

**Contexto.** As regras CRB-0008 (UPX) e CRB-0009 (seção executável cifrada) marcam suspeito em qualquer PE empacotado, inclusive o de editores legítimos que assinam o que distribuem. A passagem da F2 deixou isso pendente: "UPX e entropia não consideram a assinatura". A assinatura é um sinal independente do conteúdo e forte quando a cadeia chega a uma raiz confiável da máquina.

**Decisão provisória.**

- **Onde e quando.** O núcleo chama `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`) só no arquivo selecionado, só quando ele é PE e só quando uma regra de empacotamento casou nele, sobre o mesmo handle já aberto e hasheado. Verificar todo PE recalculava o hash Authenticode do arquivo inteiro e piorou o p95 dos mods de 125 para 231 ms, para nenhum uso da política; a verificação sob demanda tira esse custo. Medição limpa, já com o LPAC do ADR-009 e comparada com as rodadas da política 0.3.0: System32 com p50 de -0,7% e p95 de +2,5%; mods com p50 de +12,0% e p95 de +12,7%, abaixo do limite de 15% do `PERF-01` e sem causa isolada. Falsos positivos, cobertura e lacunas ficaram idênticos nos dois corpora. Objetos internos de contêiner não têm caminho nem handle e não são verificados.
- **Offline.** Sem revogação e sem buscar cadeia na rede (`WTD_REVOKE_NONE`, `WTD_CACHE_ONLY_URL_RETRIEVAL`, `WTD_REVOCATION_CHECK_NONE`).
- **Só assinatura embutida.** Catálogos do sistema não são consultados; arquivo assinado só por catálogo aparece como "sem assinatura embutida".
- **Resultado.** Quatro estados: válida (com o nome simples do signatário, limitado a 128 caracteres), sem assinatura, não confere com o conteúdo e não confiável (com o código). Todos viram evidência de observação com origem `authenticode:wintrust`. Só "válida" carrega indicador (`valid_signature`).
- **Política 0.4.0.**
  - Regras com `cerberus = "packing"` (CRB-0008 e CRB-0009) geram `packing_pattern`. Ele é suspeito, salvo quando o mesmo objeto tem `valid_signature`; aí vira contexto e o motivo registra isso.
  - A assinatura nunca rebaixa `malicious_pattern`, hash malicioso nem `suspicious_pattern` comum, e não substitui o plano mínimo.
  - Assinatura que não confere fica como contexto sem indicador, para não criar falso positivo novo antes de haver medição.
- **Fronteira.** O worker não pode emitir `valid_signature`: a validação da resposta só aceita dele os indicadores de padrão das regras enviadas (`T-FUZ-02/assinatura-forjada`).

**Alternativas.**
- **Verificar no worker contido:** o AppContainer não lê o arquivo pelo caminho (ADR-009), e o Wintrust precisa do caminho ou do handle e de serviços de criptografia do sistema.
- **Parser próprio de PKCS#7 e cadeia X.509:** mais código de alto risco que o componente do sistema que o Windows já usa em todo download.
- **Rebaixar qualquer suspeito quando assinado:** abriria espaço para certificados roubados apagarem sinais que não têm relação com empacotamento.

**Riscos aceitos.**
- O Wintrust interpreta bytes não confiáveis fora do worker. É o mesmo componente que o Windows e o SmartScreen executam em todo arquivo baixado; o risco fica registrado contra o princípio do ADR-009.
- Sem revogação, um certificado revogado ainda aparece como válido. Certificados roubados existem; por isso o rebaixamento vale só para empacotamento.
- Entre o hash e a verificação, outro processo poderia alterar o arquivo, porque o handle é aberto com compartilhamento de escrita.

**Verificação.** `T-SIG-01`:
- binário com assinatura embutida da Microsoft, copiado para pasta temporária: válida;
- PE sintético: sem assinatura;
- cópia com um byte trocado: não confere;
- ponta a ponta com regra de empacotamento: assinado vira "ausência de evidências", sem assinatura vira suspeito, e o arquivo que não é PE não é verificado.

`T-POL-01` tem cinco casos de política. A reavaliação dos corpora está no [pacote de regras](../09-Experimentos/Pacote-de-Regras.md).

**Reavaliação.** Ao incluir catálogos do sistema, revogação com rede autorizada ou verificação de objetos internos, ou se aparecer malware assinado empacotado no corpus.
