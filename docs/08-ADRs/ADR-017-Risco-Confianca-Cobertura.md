---
id: ADR-017
title: Risco, confiança e cobertura separados
status: provisorio
owner: deteccao
updated: 2026-11-19
---

# Risco, confiança e cobertura separados

[Registro](Registro.md) · [ADR-004](ADR-004-Evidencia-e-Cobertura.md) · [Contratos](../03-Arquitetura/Contratos.md) · [Arquitetura híbrida](../03-Arquitetura/Arquitetura-Hibrida.md)

**Contexto.** O relatório 0.8.0 tem `Assessment` (decisão), `read_status` e `gaps` em texto livre. Com várias camadas, a mesma ausência de achado pode significar "examinado e limpo", "etapa desligada", "ferramenta indisponível" ou "conteúdo inacessível". O [ADR-004](ADR-004-Evidencia-e-Cobertura.md) já exige cobertura explícita; falta um formato tipado.

**Decisão provisória.**

- **Risco** continua sendo o `Assessment` da política.
- **Cobertura** passa a ter estágios tipados por sujeito (`Subject.stages`, contrato 0.9.0, aditivo): `stage`, `status`, `tool_version`, `duration_ms` e `detail`. Estados: `completed`, `not_applicable`, `disabled`, `unavailable`, `budget_exceeded` e `failed`. Contagens por formato acompanham o estágio (bytes lidos pelo YARA, entradas examinadas/declaradas, bytes expandidos/declarados). Não existe porcentagem única de cobertura.
- **Confiança** é derivada em Rust a partir da aplicabilidade de cada detector, da calibração validada, da concordância entre detectores independentes e dos estágios exigidos pelo perfil. Sai como nível discreto com motivos. Entra depois dos estágios, quando houver mais de uma fonte além das regras.
- **Categorias de evidência**: observada, capacidade inferida, previsão estatística, desconhecida, etapa não executada, falha de ferramenta e conteúdo inacessível, mapeadas em `EvidenceCategory`, `stages` e `read_status` conforme a [arquitetura](../03-Arquitetura/Arquitetura-Hibrida.md).
- **Regra.** Estágio omitido nunca conta como negativo. Estágio exigido que terminou em `failed` ou `budget_exceeded` reduz a confiança. Ferramenta fora do `MINIMAL_PLAN` não muda `read_status`.
- `gaps` continua existindo para não quebrar consumidores.

**Alternativas.** Um número de cobertura de 0 a 100 seria arbitrário e esconderia o motivo. Converter tudo em `gaps` manteria o texto livre, que não permite regra nem filtro na interface.

**Riscos.** Mais campos no relatório e no Inspetor. Mitigação: campos opcionais e leitor 0.8.0 aceito.

**Verificação.** `COV-01`, `AR-01` e `DET-01`.

**Reavaliação.** Quando a primeira ferramenta (H2) e o roteador (H3) estiverem medidos.
