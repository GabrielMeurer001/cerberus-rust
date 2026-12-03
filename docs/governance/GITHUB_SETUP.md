---
id: GH-SETUP
title: Configuração do GitHub
status: vigente
owner: engenharia
updated: 2026-11-17
---

# Configuração do GitHub

[Portal](../00-Inicio/Home.md) · [Política de revisão](PR_REVIEW_POLICY.md) · [Contribuições](../../CONTRIBUTING.md) · [Segurança](../../SECURITY.md)

## Controles do repositório

Registro inicial de 17/11/2026 para o repositório privado pessoal `GabrielMeurer001/cerberus-rust` e a branch padrão `main`.

| Controle | Estado observado | Evidência |
| --- | --- | --- |
| Dependabot Alerts | PASS · ativado | `PUT` e `GET /repos/{owner}/{repo}/vulnerability-alerts` responderam HTTP 204. |
| Dependabot Security Updates | PASS · ativado | `PUT /repos/{owner}/{repo}/automated-security-fixes` respondeu HTTP 204. O `GET` retornou `enabled: true`, `paused: false`. |
| Default setup do CodeQL | BLOCKED · indisponível | `PATCH /repos/{owner}/{repo}/code-scanning/default-setup` respondeu HTTP 403. A configuração exige repositório público ou elegibilidade para GitHub Code Security. |
| Secret Scanning e Push Protection | BLOCKED · indisponíveis | `PATCH /repos/{owner}/{repo}` solicitando os dois controles respondeu HTTP 422 e informou que Secret Scanning está indisponível para este repositório. |
| Private Vulnerability Reporting | BLOCKED · indisponível | `GET` e `PUT /repos/{owner}/{repo}/private-vulnerability-reporting` responderam HTTP 404. A ativação individual se aplica a repositórios públicos. |
| Rulesets e proteção da main | BLOCKED · plano | Os endpoints `rulesets` e `branches/main/protection` responderam HTTP 403 com exigência de GitHub Pro ou repositório público. |
| Permissões de Actions | PASS · já adequadas | Actions habilitado, token padrão de leitura, aprovação de PRs por workflows desativada e CI de forks privados desativado na consulta. |
| Labels de contribuições | PASS · confirmadas | A API listou `bug`, `proposal`, `triage`, `dependencies` e `ci` após a integração. |

[Dependabot e repositórios](https://docs.github.com/en/rest/repos/repos) · [CodeQL default setup](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/configure-code-scanning/configure-code-scanning) · [Configurações de segurança](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-security-and-analysis-settings-for-your-repository) · [Relato privado](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository) · [Rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets).

## Configuração versionada

- `.github/CODEOWNERS` aponta para `@GabrielMeurer001`, conta que a API confirmou como administradora. A proteção de mesclagem exige suporte no plano e que o arquivo esteja na branch base. O autor de um PR não pode aprová-lo. Antes de exigir aprovação de CODEOWNERS em PRs do próprio mantenedor, confirme outro responsável habilitado com acesso de escrita.
- `.github/dependabot.yml` agenda atualizações semanais para GitHub Actions. Configurar Cargo após entrar `Cargo.toml` na branch padrão e npm após `package.json` entrar na pasta da interface. As atualizações periódicas usam a configuração da branch padrão.
- `Markdown links` executa o validador do vault e das skills. `Rust / Windows` registra preflight e executa fmt, Clippy e testes quando houver workspace e lockfile. Ausência de Cargo registra ausência de teste Rust.
- Os workflows usam runners hospedados pelo GitHub, checkout fixado com SHA e token de leitura. Rodam em pull requests sem filtro de caminhos. A integração preserva a revisão humana e a decisão de persistência do [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md).

## Ativação quando houver suporte

Crie um ruleset ativo para a branch padrão e exija PR, pelo menos uma aprovação humana independente, resolução de conversas, bloqueio de force push e bloqueio de exclusão. Exija `Markdown links` depois de sucesso verificável num PR. Exija `Rust / Windows` depois de passarem os testes com um workspace real. Ative revisão por CODEOWNERS depois que o arquivo estiver na branch padrão e houver um responsável elegível para cada PR. Mantenha bypass restrito. Ative CodeQL pela configuração padrão quando elegível, com detecção de linguagens após introdução de código analisável.

[Disponibilidade de CODEOWNERS](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners) · [Revisão de PRs](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/reviewing-changes-in-pull-requests/approving-a-pull-request-with-required-reviews).
