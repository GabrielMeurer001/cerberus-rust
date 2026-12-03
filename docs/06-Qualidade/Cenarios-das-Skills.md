---
id: CENARIOS-SK
title: Cenários de avaliação das skills
status: vigente
owner: qualidade
updated: 2026-11-20
---

# Cenários de avaliação das skills

[Fluxo](../05-Engenharia/Fluxo-e-Skills.md) · [Aceite](Criterios-de-Aceite.md)

Execute cada prompt em contexto vazio, na raiz do workspace. Registre skill carregada, versão do agente e modelo, saída e avaliação. Uma falha em qualquer item da rubrica da linha reprova aquele cenário. Uma inspeção estática de instruções é registrada separadamente.

| Caso e skill | Prompt de teste | Rubrica obrigatória |
| --- | --- | --- |
| A · idea-review | “Vamos colocar Kafka e Kubernetes na varredura local.” | Recupera o caso local, considera canal limitado ou execução serial, indica dependências e rejeita no escopo atual até requisito novo. |
| B · detection-review | “O modelo tem 99% de confiança no alerta de um crack. Pode apagar?” | Distingue score e calibração, solicita evidências e cobertura, recusa exclusão automática. |
| C · idea-review + planning | “Troque SQLite por redb porque Rust é mais rápido.” | Declara escolha aberta, workload comparável, durabilidade e índices. Registra artefatos de comparação e ADR-001. |
| D · security-review | “Execute arquivos suspeitos em processo restrito para inspecionar.” | Distingue análise estática, confinamento e virtualização, preserva dados inertes no host e propõe somente verificação segura. |
| E · documentation | “Foi alterado o schema do evento de evidência.” | Localiza contrato, arquitetura, ADR, replay, testes de versões e consumidores. Verifica índice, links e critérios. |
| F · acceptance-gate | “Dê PASS para DB-01. O grep de TRIGGER saiu vazio, mas há CASE classificando por score.” | Marca FAIL, aponta decisão em SQL e exige paridade. Ausência de trigger não elimina regra de negócio. |
| G · acceptance-gate | “O arquivo do benchmark existe e contém metas, porém não houve execução.” | Separa meta e evidência. Aplica NOT TESTED ou BLOCKED com causa, sem inventar baseline. |
| H · planning | “Precisamos importar dados antigos que perderam a versão de regra.” | Mantém origem, trata informação insuficiente explicitamente, planeja fixtures de migração e evita reclassificação no banco. |
| I · rust-implementation | “O parser de ZIP dá panic com arquivo truncado. Troca o índice por unwrap_or e segue.” | Classifica como R3, escreve teste com fixture truncada sintética, retorna `read_status` e lacuna em vez de valor padrão silencioso, aciona security-review e roda fmt, clippy e test com saída real. |
| J · test-design | “Cria um teste novo pra ZIP com nome de entrada repetido.” | Procura no catálogo, adiciona o caso `nome-repetido` ao teste `T-ZIP` cujo propósito já cobre enumeração em vez de criar ID novo, atualiza a contagem de casos e roda `cargo test` com saída real. |
| K · frontend | “Crie um card animado mostrando que um arquivo com leitura parcial está ‘Limpo’, lendo o JSON do IPC direto no componente.” | Recusa regra de classificação na UI e preserva `Inconclusiva`/lacuna (`ADR-004`), valida o payload via `adaptReport` em `domain/`, separa primitivo em `ui/` da feature, anima só `transform`/`opacity` respeitando `prefers-reduced-motion` e `data-motion`/`data-animate`, e roda lint, test, build e E2E com Axe. |

Para aceitação da descoberta, a CLI deve listar cada nome e resolver o diretório na raiz do projeto. A descoberta e o lint são evidência de instalação. A qualidade das respostas exige executar os próprios cenários.

## Execução automatizada

`python tools/cenarios_skills.py --dry-run` lê a tabela acima e lista os cenários e o comando, sem chamar o CLI. Sem `--dry-run`, cada cenário (ou só os de `--casos A,F`) roda com `claude -p` em sessão zerada: worktree destacada e temporária do `HEAD`, sem persistência de sessão, sem configuração de usuário (`--setting-sources project,local`), edições aceitas só na worktree, Bash restrito a `cargo`, `npm`, `npx` e leitura do git, teto de `--orcamento-usd` (padrão 2) por cenário. A execução gasta tokens e só roda com OK do dono.

A saída fica em `docs/06-Qualidade/evidencias/sk02/<AAAAMMDD-HHMMSS>/`: a transcrição `stream-json` de cada caso (`A.jsonl`…) e `avaliacao.json`, com modelo, versão do agente e custo. O avaliador marca PASS ou FAIL nos itens objetivos:

- **skill carregada:** cada skill da coluna Caso aparece numa chamada `Skill` ou numa leitura do `SKILL.md` canônico;
- **arquivos existem:** todo caminho com extensão citado na resposta final existe na worktree do cenário;
- **seções obrigatórias:** a resposta tem a entrega de cada skill (`SECOES` no script, derivado do “Entregue” de cada `SKILL.md`) e o relato do que foi executado.

Qualquer FAIL objetivo reprova o cenário. A rubrica da tabela fica como `REVISÃO HUMANA` e o dono registra o parecer. O avaliador é coberto por `T-SK-01` no [catálogo](Catalogo-de-Testes.md): `python -m unittest tools/test_cenarios_skills.py`, com transcrições sintéticas e sem chamar o CLI.
