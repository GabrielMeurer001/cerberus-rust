# Plano de pesquisa

O objetivo desta etapa é reunir evidências suficientes para escolher uma abordagem inicial em Rust e justificar seus limites. O cenário é a análise local, sob demanda, de arquivos que o usuário seleciona no Windows.

| Tema | Pergunta a investigar | Evidência a registrar |
| --- | --- | --- |
| Estratégias de detecção | O que assinaturas e sinais estáticos conseguem identificar de modo reproduzível em executáveis, instaladores e jogos? | Tipos de evidência, exemplos benignos e lacunas de cobertura. |
| Motores existentes | Quais opções fazem sentido no Windows considerando licença, instalação, atualizações locais e resultados retornados? | Comparação com documentação primária, condições de uso, comportamento em caso de falha e esforço de integração. |
| Arquivos compactados | Quais formatos vale avaliar primeiro? Como apresentar conteúdo cifrado, formato desconhecido ou análise interrompida? | Matriz de formatos e casos com arquivos inofensivos, incluindo incompatibilidades, integridade e cobertura. |
| Recursos e segurança | Que limites de tempo, tamanho, memória e profundidade devem ser avaliados? Como tratar caminhos inacessíveis, links e cancelamento? | Casos de teste e medições de tempo, memória e comportamento sob interrupção. |
| Falsos positivos | Como montar um conjunto pequeno e versionado de jogos, mods e instaladores benignos com procedência e rótulos verificáveis? | Critérios de inclusão, licença, resultado esperado e registro dos alertas por tipo de arquivo. |
| Análise incompleta | Quais estados a pessoa precisa distinguir para interpretar o resultado no terminal e na interface gráfica? | Exemplos para falha de leitura, erro de análise, limite, arquivo ignorado, conclusão sem detecção e detecção. |

## Decisões em aberto

- Motor de detecção e estratégia de atualização.
- Bibliotecas, componentes e arquitetura compartilhada entre CLI e interface gráfica.
- Formatos aceitos e tratamento de arquivos compactados.
- Formato do relatório, critérios de severidade e representação da cobertura.
- Orçamento de recursos e critérios de aceitação da primeira versão.

## Quando a pesquisa estiver pronta

Reunir as fontes consultadas, os critérios de comparação e as lacunas encontradas. Registrar cada decisão com as opções consideradas, o motivo da escolha, os limites conhecidos e a evidência que poderia mudar a escolha. Usar esse material para desenhar a arquitetura e definir os testes da primeira versão.
