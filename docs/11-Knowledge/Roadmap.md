---
id: KN-ROADMAP
title: Roadmap do Cerberus Knowledge
status: provisorio
owner: engenharia
updated: 2026-11-20
---

# Roadmap do Cerberus Knowledge

[Visão](Visao-e-Requisitos.md) · [Roadmap do produto](../07-Planejamento/Roadmap.md) · [Aceite](Criterios-de-Aceite.md)

**Descongelamento de 20/11/2026.** O mantenedor descongelou só K0–K2, sem modelos. K0 (pesquisa e [experimento](Experimento-K0.md)), K1 (base oficial) e K2 (busca offline) podem ser implementados. K3 a K8 seguem congelados, e nenhum modelo entra no pacote nem no fluxo do K2.

K0 organiza propostas e pré-requisitos enquanto o núcleo evolui. As fatias funcionais dependem da consolidação do núcleo. Os gates são cumulativos conforme o escopo entregue. Uma falha bloqueante retém a capacidade afetada e mantém a última versão validada.

| Fase | Dependências | Entregável e teste decisivo | Gate ou decisão de avanço |
| --- | --- | --- | --- |
| K0 · Pesquisa e contratos | Fundação F0 | Requisitos, modelo de dados, fluxos, ameaças, ADRs provisórios e matriz de aceite. Definir corpus editorial, perfil de máquina, perguntas e procedimento de benchmark: [Experimento K0](Experimento-K0.md), com metas registradas antes da medição. | Documentação alcançável e critérios rastreáveis. Escolhas técnicas aguardam experimentos. |
| K1 · Base oficial | K0 (a condição de núcleo consolidado foi atendida pelo descongelamento) | Coleção inicial pt-BR com procedência, licença, curadoria e fixtures. Gerar artefato inicial local e verificar integridade. | KN-AC01 (integridade e presença), KN-AC02 (origem) e licenças revisadas. Consulta de ponta a ponta fecha em K2. |
| K2 · Busca offline | K1 | Implementar a menor busca textual com filtro, licença, trecho e origem. Comparar busca simples, FTS5 e Tantivy conforme volume e store operacional. | KN-AC01, KN-AC02, KN-AC03, KN-AC08, KN-AC09 e DB-01 aplicável. Registrar baseline antes de ampliar. |
| K3 · RAG local | K2, permissões de consulta e verificação de saída | Comparar recuperação textual, semântica e híbrida em corte cego. Só introduzir geração local se os trechos validados melhorarem a tarefa. Testar abstenção e operação em CPU. | KN-AC02, KN-AC06 a KN-AC09. A geração segue opcional e depende de ganho demonstrado. |
| K4 · Personalização | K2 e validação de parser, com K3 opcional | Importar Markdown/TXT, coleções desativáveis, exclusão e exportação explícita. Provar isolamento durante consulta e reconstrução. | KN-AC03, KN-AC05 a KN-AC07 e DB-01. Evitar formatos ativos e catálogos remotos neste marco. |
| K5 · Atualizações | K1/K2 e mecanismo de confiança do produto validado via SEC-03 | Instalar pacote integral assinado e recuperar falhas em staging/ativação. Testar compatibilidade, expiração, rollback e dados pessoais. Deltas dependem de ganho. | KN-AC04, KN-AC05, KN-AC07 e DB-01. Canal remoto de atualização só após validação. |
| K6 · Integração | K2, contrato de evidência versionado e controles F3/R-02 aplicáveis | Abrir porta de leitura por sessão/sujeito com minimização, autorização e revisão de cobertura. Comparar tela com o resultado de origem. | KN-AC03, KN-AC06 e KN-AC10. Sem acesso direto do modelo ao store operacional. |
| K7 · Grafo de conhecimento | K2 e um caso de descoberta comprovado. K6 e F3 para vínculos com varreduras. | Relações com fonte e versão em consulta local. Verificar rastreabilidade com situações que separam associação de observação. | KN-AC02, KN-AC08, KN-AC09 e KN-AC10 se houver vínculo com scanner. |
| K8 · Ecossistema | K4/K5 e governança de distribuição | Compartilhamento opcional entre coleções. Catálogo comunitário só com política de confiança, licença, remoção e custo de moderação comprovados. | KN-AC03 a KN-AC07 e aceite da distribuição. Catálogo e adaptadores externos exigem avaliação própria. |

Fechar a pesquisa com uma cadeia curta. Guias oficiais curados → busca local offline → comparação medida de recuperação → geração opt-in, se houver benefício. A prioridade de instalação é um produto útil com documentos e citações completos.

## Skills planejadas

| Candidata | Aproveitar agora | Quando separar |
| --- | --- | --- |
| `cerberus-knowledge-research` | `cerberus-idea-review` e `cerberus-documentation` para fontes, versões, procedência e licenças. | Quando K1 tiver fluxo editorial recorrente com corpus oficial e rubrica de avaliação. |
| `cerberus-knowledge-curator` | `cerberus-documentation` para metadados e revisão editorial, `cerberus-acceptance-gate` para trilha de evidência. | Quando K1/K5 tiverem manifesto estável, catálogo reproduzível de pacotes e processo de curadoria a repetir. |
| `cerberus-rag-review` | `cerberus-security-review` para fronteira, `cerberus-acceptance-gate` para testes e `cerberus-detection-review` como referência para avaliação e abstenção. | Quando K3 tiver conjunto de referência, contrato de citações e cenários de isolamento e prompt injection próprios. |

As candidatas ficam planejadas nesta fase. As skills existentes estão no [fluxo de engenharia](../05-Engenharia/Fluxo-e-Skills.md).
