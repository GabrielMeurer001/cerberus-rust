---
id: DET
title: Catálogo de observações defensivas
status: vigente
owner: deteccao
updated: 2026-11-17
---

# Catálogo de observações defensivas

[Mapa](../00-Inicio/Mapa-do-Conhecimento.md) · [Contratos](../03-Arquitetura/Contratos.md)

Papéis e técnicas podem coexistir na mesma ocorrência. Esta tabela descreve o que o analisador consegue observar e o contexto necessário para qualificar cada achado. A CLI estática tem cobertura de artefatos declarados. Sensores e comportamento correspondem a pesquisa posterior.

| Classe ou técnica | Contexto e observação defensiva | Limites e análogo legítimo |
| --- | --- | --- |
| Vírus infectador | Mudança inesperada em executáveis ao longo de versões e padrões específicos verificáveis. | Atualizadores alteram arquivos. Metadados e hash identificam mudanças e igualdade. |
| Trojan e loader/dropper | Artefato distribuído como programa útil ou que instala componentes. Observar recursos/arquivos filhos e procedência. | Instalador legítimo também incorpora e instala componentes. |
| Worm | Propagação entre máquinas. Correlacionar sensor de rede e novas execuções no mesmo contexto autorizado. | Inventário e distribuição corporativa criam padrões semelhantes. Scanner estático não observa propagação. |
| Infostealer | Combinar metadados de acesso a armazenamento sensível e contexto temporal de processo e rede. | Backups e gestores de senha acessam dados semelhantes. Privacidade exige observar metadados e dispensar segredos. |
| Ransomware e wiper | Alterações em massa e associação a processo e impacto de recuperação. | Ferramentas de limpeza, criptografia e backup modificam muitos arquivos. Artefatos estáticos não demonstram execução. |
| Spyware e keylogger | Sinais de monitoramento, persistência e comunicação sob contexto autorizado. | Acessibilidade e automação legítimas têm capacidades parecidas. |
| RAT/backdoor | Relações observadas entre execução, comunicação e persistência, com procedência. | Administração remota pode usar as mesmas capacidades. |
| Miner malicioso | Consumo sustentado e contexto de execução ou comunicação. | Renderização, jogos e mineração consentida também usam muitos recursos. |
| Rootkit/bootkit | Inventário de drivers e diagnósticos de integridade, com origem de cada verificação. | Sensor em user mode depende do kernel. Resultado saudável de um campo não garante cobertura do boot ou kernel. |
| Fileless e scripts | Evidência estática de scripts ou evento disponível de execução e descendência. | Automação e administração legítimas usam interpretadores. AMSI depende da integração existente. |
| Persistência e injeção | Relações fornecidas por sensores para novos serviços, tarefas ou manipulação de processo. | Atualizadores, depuradores e produtos de segurança também alteram estado ou interagem com processos. |
| PUA e extensões abusivas | Permissões da extensão, comportamento observado, procedência e consentimento. | Extensões legítimas podem ter permissões amplas. Classificação exige contexto de uso. |

Cada ficha de detecção deve declarar a classe de evidência, fontes, alternativas benignas, lacunas e fixtures. Use [NIST SP 800-83 Rev. 1](https://csrc.nist.gov/pubs/sp/800/83/r1/final), [ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/), [D3FEND](https://d3fend.mitre.org/) e [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) para vocabulário e referência defensiva. Consulta em 17/11/2026.
