---
id: AMEACAS
title: Modelo de ameaças do Cerberus
status: provisorio
owner: seguranca
updated: 2026-11-20
---

# Modelo de ameaças do Cerberus

[Portal](../00-Inicio/Home.md) · [Fronteiras](../03-Arquitetura/Arquitetura-Inicial.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

Ativos são o host e seus arquivos, o escopo autorizado, a integridade e disponibilidade das análises, os dados do usuário e a confiança em atualizações. As fronteiras incluem arquivo e worker, worker e núcleo, processo e store, distribuição e ativação, uso local e exportação. Classificação STRIDE indica a natureza do risco. Os testes usam arquivos inofensivos, casos de corrupção sintética e falhas simuladas.

| Risco | STRIDE | Controle e teste observável | Gate |
| --- | --- | --- | --- |
| Bytes inválidos ou expansão excessiva derrubam scanner | D, E | Worker confinado com quotas. Validar faixas, formatos e orçamentos efetivos. Testar truncamento, expansão limitada, erro de worker e continuidade. | SEC-01, AR-02 |
| Caminho, junção ou arquivo muda durante leitura | T, E | Escopo resolvido e handle por identidade. Verificar mudanças e negar expansão de escopo. Casos seguros com troca de arquivo benigno e links para fixtures fora do escopo. | SEC-01 |
| Worker ou UI apresenta mensagem falsa, excessiva ou inválida | S, T, E, D | ACL e identidade de instância, mensagens tipadas e limitadas, operações fechadas e verificação no núcleo. Usar cliente de testes sem permissão e mensagens sintéticas. | SEC-01, AR-01 |
| Pacote de regra, modelo, app ou Health adulterado, antigo ou expirado | S, T | Verificar manifesto, digest, assinatura, compatibilidade, época/versão e limites. Testar falhas com chaves e pacotes de fixture sem efeito externo. | SEC-03 |
| Corrupção ou adulteração de banco/cache altera conclusão ou perde histórico | T, R, D | ACL, controle Rust e validação na leitura, registro de proveniência, transação e recuperação. A política vigente é autorizada fora do banco. Simular falha/alteração de dados inertes. | DB-01, DB-02 |
| Logs, relatórios, grafo ou exportação expõem dados pessoais | I | Redigir dados sensíveis, minimizar campos e limitar exportação por consentimento. Testar dados sentinela inertes e operação offline. | SEC-02 |
| Sensores desligados ou lacunas passam por cobertura completa | T, D | Health e ingestão devolvem suporte, versão e perda observada. Testar sensor ausente e atraso por sequência sintética. | WIN-01 |
| Resposta automática ou restauração incorreta modifica arquivos | E, T, D | Quarentena opcional e desligada por padrão ([ADR-022](../08-ADRs/ADR-022-Quarentena-Real.md)): só "ameaça identificada", decidido no núcleo; SHA-256 conferido antes e depois de mover; restauração recusa destino ocupado e cofre adulterado; exclusão só com confirmação explícita. `T-QUAR-01`, `T-GUI-04`. | SEC-01, REL-01 |
| Detonação em contexto inadequado afeta host | E, I | Análise inerte. AppContainer serve ao confinamento do parser e Job Object às quotas. Execução real só em laboratório offline em VM, nunca no host, com validação da fronteira por sondas benignas ([ADR-021](../08-ADRs/ADR-021-Isolamento-Avancado-em-Laboratorio.md), proposto). | SEC-01, P3 |

A [arquitetura híbrida](../03-Arquitetura/Arquitetura-Hibrida.md) acrescenta estas ameaças:

| Risco | STRIDE | Controle e teste observável | Gate |
| --- | --- | --- | --- |
| Ferramenta externa (DiE, capa, FLOSS) explorada por arquivo hostil | E, I, T | Processo próprio em perfil AppContainer por ferramenta, sem rede, Job Object, prazo, saída limitada e cópia do objeto na pasta privada ([ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md)). Testar acesso ao arquivo do usuário, rede e prazo. | TOOL-01 |
| Ferramenta ou modelo substituído no disco | T, S | SHA-256 fixado em manifesto revisado, conferido antes de cada execução ou carga; formatos sem execução de código (sem pickle). | TOOL-01, SEC-03 |
| Saída de ferramenta forjada ou truncada vira evidência | T, S | Esquema por versão validado em Rust; truncado vira estágio `failed`; fonte nova em shadow sem indicador. | TOOL-01, COV-01 |
| Emulador executa caminho que escapa ou consome recursos | E, D | Mesmo caminho contido, limites de instruções e tempo, dumps tratados como entrada não confiável. | EMU-01 |
| Texto do binário manipula a LLM | T, E | LLM sem ferramentas, evidência citada como dado, saída sem efeito no veredito ou no relatório. | LLM-01 |
| Reutilização de PID ou mudança de binário em disco no Sentinel vincula evento ou análise ao processo errado | S, T | Chave `ProcessKey` com `boot_id`, `pid` e `created_at_unix_ms`; validação `parent.created_at <= child.created_at`; flag `disk_modified_after_start` quando o executável em disco mudou ([ADR-020](../08-ADRs/ADR-020-Sentinel-Telemetria-e-Fronteiras.md)). | WIN-01, AR-04 |
| Linha de comando, log de evento ou domínio DNS no Sentinel expõe segredo ou injeta instruções no Oracle | I, T, E | Redação de argumentos sensíveis na ingestão (`redact_command_line`), sanitização de strings não confiáveis no `OracleCaseView` e consulta somente leitura. | SEC-02, LLM-01 |
| Relatório importado do laboratório (P3) forjado, truncado ou com conteúdo hostil | T, S, E | Importação num sentido só, esquema versionado validado em Rust com limites, relatório adulterado recusado, sem importar binários na primeira fatia e sem efeito de rebaixar achado estático ([ADR-021](../08-ADRs/ADR-021-Isolamento-Avancado-em-Laboratorio.md)). | SEC-01, P3 |
| Amostra escapa da VM do laboratório para o host ou para a rede | E, I | VM dedicada sem LAN, pastas compartilhadas, área de transferência ou credenciais, restaurada por snapshot. Sondas `le`, `rede`, `escreve` e `filho` da ferramenta falsa precisam falhar dentro da fronteira antes de qualquer amostra real (D9). | P3 |

O aplicativo não pode atestar integridade de um Windows cujo kernel ou administrador já foi comprometido. Diagnóstico preserva estado `unknown` e ausência de sensor. O controle de integridade dos arquivos locais é complemento à autoridade da política assinada. [Microsoft Application Isolation](https://learn.microsoft.com/en-us/windows/security/book/application-security-application-isolation) · [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) · [TUF](https://theupdateframework.github.io/specification/latest/).

A trilha futura do Knowledge tem ameaças próprias de ingestão, coleções, citações e geração por modelo. [Segurança e atualização do Cerberus Knowledge](../11-Knowledge/Seguranca-e-Atualizacao.md).
