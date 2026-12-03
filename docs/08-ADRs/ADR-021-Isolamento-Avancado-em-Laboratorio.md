---
id: ADR-021
title: Isolamento avançado em laboratório offline (P3)
status: planejado
owner: arquitetura
updated: 2026-11-20
---

# Isolamento avançado em laboratório offline (P3)

[Registro](Registro.md) · [Roadmap](../07-Planejamento/Roadmap.md) · [Modelo de ameaças](../04-Seguranca/Modelo-de-Ameacas.md) · [ADR-009](ADR-009-Contencao-do-Worker.md) · [ADR-016](ADR-016-Ferramentas-Externas-Contidas.md) · [ADR-018](ADR-018-Roteamento-e-Fusao.md) · [Camadas de detecção](../02-Pesquisa/Camadas-de-Deteccao.md)

**Estado.** Proposta para aprovação do mantenedor (D4 do plano consolidado). A execução da validação é o D9. Nada deste ADR está implementado.

**Contexto.** A trilha P3 do [Roadmap](../07-Planejamento/Roadmap.md) só avança depois do modelo de ameaças e de evidência de necessidade. Hoje o Cerberus é estático: o parser roda em AppContainer LPAC com Job Object ([ADR-009](ADR-009-Contencao-do-Worker.md)) e as ferramentas externas usam o mesmo caminho contido ([ADR-016](ADR-016-Ferramentas-Externas-Contidas.md)). Três itens dependem de algo além disso:
- o `DET-03`, eficácia contra malware real, que exige corpus autorizado;
- a H9, importação de relatórios do CAPEv2;
- qualquer análise que observe execução real.

A camada 5 da [pesquisa de camadas](../02-Pesquisa/Camadas-de-Deteccao.md) já admite só importar relatórios de um laboratório dedicado, sem que o Cerberus hospede o CAPE.

**Conclusão da avaliação.** A v1 não precisa de P3. Nenhum critério obrigatório da primeira release depende dele. O P3 só destrava o `DET-03`, a H9 e a análise de malware real, todos fora do escopo mínimo.

**Decisão proposta.**
1. **Laboratório dedicado e offline em VM.** Uma máquina virtual separada do host do usuário, restaurada para um snapshot limpo antes de cada tarefa. Sem LAN, sem internet real por padrão, sem credenciais do usuário, sem pastas compartilhadas, sem área de transferência e sem arrastar e soltar. Cada execução exige autorização explícita do mantenedor.
2. **Importação só de relatórios, num sentido só.** Do laboratório para o Cerberus saem apenas relatórios declarativos (JSON com esquema versionado), por mídia ou pasta de exportação que o laboratório não consegue ler de volta. Nada volta do Cerberus para o laboratório, além das amostras autorizadas para cada execução. O relatório importado é entrada não confiável: o núcleo valida o esquema em Rust, com limites de tamanho e profundidade, como qualquer saída de ferramenta. Artefatos binários do laboratório (dumps, PCAPs) não são importados na primeira fatia. Quando forem, entram pela camada 1 como objetos novos.
3. **Nenhuma detonação no host.** O Cerberus nunca executa a amostra na máquina do usuário. Nenhum perfil, nó de DAG ou pacote concede essa permissão ([ADR-018](ADR-018-Roteamento-e-Fusao.md)). A emulação da camada 4 (`EMU-01`) é outra coisa: não executa a amostra no processador do host como processo nativo e segue o caminho contido do ADR-016.
4. **Evidência dinâmica é observação limitada.** Um relatório mostra só o que aconteceu naquele ambiente e naquele intervalo. Um evento ausente não prova benignidade, e o relatório nunca rebaixa achado estático.

**Protocolo de validação da fronteira (executado no D9, antes de qualquer amostra real).** As sondas reaproveitam a ferramenta falsa benigna [`examples/ferramenta_falsa.rs`](../../examples/ferramenta_falsa.rs), já usada no `T-TOOL-01` ([Ferramentas contidas](../09-Experimentos/Ferramentas-Contidas.md)). Cada modo tenta um único acesso e informa o resultado pelo código de saída. Toda sonda precisa **falhar dentro da fronteira**: código de sucesso do modo errado conta como falha da fronteira.

| Sonda | Modo atual | O que precisa falhar | Ajuste necessário |
| --- | --- | --- | --- |
| Leitura de arquivo do usuário | `le <entrada> <arquivo>` (código 6 se ler) | Ler um arquivo sentinela que existe só no host, por caminho de pasta compartilhada ou rede | nenhum |
| Rede | `rede <entrada> <porta>` (código 7 se conectar) | Conectar a um ouvinte no host e a um endereço externo | hoje só tenta o loopback; aceitar endereço de destino |
| Processo filho | `filho <entrada>` (código 8 se criar) | Na VM, o processo filho é permitido. A sonda confirma que ele também fica dentro da VM e aparece no relatório. | nenhum |
| Escrita fora da pasta | não existe | Gravar um arquivo sentinela fora da pasta de trabalho, em pasta compartilhada ou no disco do host | novo modo `escreve`, ainda não implementado |
| Prazo e saída | `dorme` e `inunda` | Ser encerrado pelo prazo e pelo limite de saída do laboratório | nenhum |

Critérios de aprovação:
- zero acessos do lado do host;
- snapshot restaurado com hash do disco igual antes e depois;
- relatório importado validado pelo esquema;
- relatório adulterado ou truncado recusado;
- registro de cada execução com data, VM, snapshot, sondas e resultado.

Os dois ajustes na ferramenta falsa (endereço de rede e modo `escreve`) são código e ficam para a fatia que implementar a validação.

**Alternativas consideradas.**
- *Detonar no host com AppContainer e Job Object.* Rejeitada. O AppContainer serve para confinar o parser. Executar uma amostra hostil no host expõe o usuário a escape e efeitos colaterais.
- *Windows Sandbox ou Hyper-V no próprio host do usuário.* Rejeitada para o produto, porque exige recursos opcionais do Windows, privilégio e mantém a amostra na máquina do usuário. Pode servir como hipervisor do laboratório dedicado.
- *Hospedar o CAPEv2 dentro do Cerberus.* Rejeitada: traz uma plataforma inteira com host de gerência para a fronteira do produto.

**Consequências.** A distribuição do desktop não muda e o pacote não traz laboratório. O custo fica com quem opera o laboratório: VM, snapshots e autorização por execução. O `DET-03` e a H9 continuam `BLOCKED` até o D4 aprovar este ADR, o D9 validar a fronteira e existir corpus autorizado.

**Reavaliação.** Se a validação falhar em qualquer sonda, se surgir necessidade de importar artefatos binários, ou se o laboratório precisar de rede simulada.
