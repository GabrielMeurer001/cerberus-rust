# Cerberus

O produto inicial é um analisador estático local sob demanda para arquivos, mods e instaladores no Windows. Comece pelo [portal de engenharia](docs/00-Inicio/Home.md).

- Use a tarefa vigente para definir escopo. Consulte os ADRs vigentes e os contratos antes de mudar arquitetura, dados ou comportamento. PDFs e propostas são referências de pesquisa. Quando um contrato conflitar com um ADR vigente, registre a divergência e resolva antes de implementar.
- **Nenhuma regra de negócio no banco de dados.** O domínio e os casos de uso em Rust decidem. A persistência armazena resultados e garante integridade estrutural. Alterações em SQL, migrações, consultas ou adaptadores passam pelo [ADR-001](docs/08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md) e pelo controle `DB-01`.
- Use a skill do [fluxo de engenharia](docs/05-Engenharia/Fluxo-e-Skills.md) correspondente à tarefa. Planeje alterações que afetem contratos, persistência, decisões de produto ou fronteiras de confiança. Mudanças pequenas podem registrar objetivo, risco e verificação diretamente.
- Processe entradas desconhecidas como dados inertes. Preserve menor privilégio, limites, proveniência e cobertura. Use fixtures benignas ou sintéticas inofensivas. Preserve dados existentes e obtenha autorização para alterações destrutivas ou publicação.
- Registre decisões relevantes em ADR. Associe testes e evidências aos [critérios](docs/06-Qualidade/Criterios-de-Aceite.md). Informe o que foi executado e por que cada item pendente ficou `BLOCKED` ou `NOT TESTED`.
