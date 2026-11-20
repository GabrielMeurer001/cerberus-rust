## O que muda?
<!-- Resuma problema, solução e arquivos impactados. -->

## Tipo e risco
Classe de risco e revisão necessária conforme a [política de PR](../docs/governance/PR_REVIEW_POLICY.md).

- [ ] Documentação / tradução
- [ ] Dependências / CI
- [ ] Regra de detecção
- [ ] Parser / processamento de entrada não confiável
- [ ] Núcleo / IPC / permissões
- [ ] Quarentena / isolamento / atualizações

## Referências
Issue: <!-- #... -->
ADR / requisito: <!-- link interno -->

## Evidências de validação
- [ ] Testes foram executados (comando + resultado abaixo)
- [ ] Testes não executados (justificativa abaixo)
- [ ] Casos benignos e falsos positivos considerados
- [ ] Documentação alterada, se necessário
- [ ] Sem amostras maliciosas reais, segredos ou dados pessoais no PR

### Comandos e resultados reais
```text
<preencher; não afirmar execução sem evidência>
```

## Segurança / regressões
<!-- Quais entradas hostis, privilégios, timeouts e falhas podem afetar essa mudança? -->

## Checklist do autor
- [ ] Alteração mínima e escopo claro
- [ ] Nenhum segredo / binário de malware adicionado
- [ ] Novas dependências justificadas e licenças revisadas
- [ ] Não há mudanças de comportamento não documentadas
- [ ] Mudanças de persistência aplicam o [ADR-001](../docs/08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md) e o controle DB-01
