# Aprendizados do Cerberus em Python

O protótipo anterior é uma fonte de problemas observados e hipóteses para testar no novo projeto. As referências abaixo apontam para a revisão examinada do repositório privado do legado.

| Aprendizado | Problema que ajuda a evitar | Fonte no legado |
| --- | --- | --- |
| Tornar visíveis as falhas, os limites e os itens ignorados. Registrar o artefato afetado e a causa. | Uma falha de leitura ou um tempo limite pode produzir uma saída vazia que parece uma análise concluída. | [Cobertura e pontos cegos](https://github.com/GabrielMeurer001/cerberus/blob/d51cf6c06bbf5a8d724d59def59a1f9d2b769b6c/docs/estudo/M00-COBERTURA-E-PONTOS-CEGOS.md) |
| Distinguir sinais contextuais, como ausência de assinatura, de detecções baseadas em evidência mais forte. Exibir a base de cada conclusão. | Arquivos legítimos podem ter propriedades que também aparecem em arquivos maliciosos. Um alerta sem justificativa dificulta a investigação. | [README do protótipo](https://github.com/GabrielMeurer001/cerberus/blob/d51cf6c06bbf5a8d724d59def59a1f9d2b769b6c/README.md) |
| Preservar a relação entre o arquivo selecionado e cada artefato encontrado durante a análise. | Um achado em um item dentro de um pacote pode ser atribuído ao arquivo errado ou ficar impossível de reproduzir. | [Cobertura e proveniência](https://github.com/GabrielMeurer001/cerberus/blob/d51cf6c06bbf5a8d724d59def59a1f9d2b769b6c/docs/estudo/M00-COBERTURA-E-PONTOS-CEGOS.md) |
| Manter casos de regressão benignos com rótulos independentes do scanner. Um jogo legítimo feito em Ren’Py, por exemplo, ajuda a testar alertas que tratam a presença do framework e de seus arquivos como evidência suficiente. | Regras podem parecer eficazes em um conjunto pequeno e elevar falsos positivos em jogos comuns. | [Ecossistema de jogos e corpus](https://github.com/GabrielMeurer001/cerberus/blob/d51cf6c06bbf5a8d724d59def59a1f9d2b769b6c/docs/estudo/M03-ECOSSISTEMA-GAMER-E-CORPUS.md) |

Registrar os exemplos de regressão com procedência, comportamento esperado e justificativa do rótulo. Reproduzir os aprendizados com arquivos benignos, artefatos sintéticos inofensivos e arquivos de teste padronizados.
