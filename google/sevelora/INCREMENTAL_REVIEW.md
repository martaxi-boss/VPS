# Sevelora: diagnóstico e revisão incremental

A montra portuguesa mantém o catálogo selecionado pelo sincronizador das 00h00
(Europe/Lisbon). O serviço de localização gera candidatos apenas se faltar texto
válido para a origem corrente. Uma troca de preço não invalida a aprovação.
A revisão inicial completa e o rollback continuam independentes deste fluxo.

## Recibo de leitura

`scripts/sevelora-google-translation-status.py` reaproveita o validador e a fila do
worker atual. Não chama Google ou ViveLaVita e não publica, não aprova, não copia
ficheiros e não lê credenciais. A saída é uma linha com contagens por idioma:

- `approved`: tradução ativa compatível com a origem e revisão atuais.
- `missing_candidate`: ainda não há nome e descrição candidatos utilizáveis
  para a origem atual. Consultar o resultado do serviço de localização e da
  repetição já agendada; este estado **não prova** falha do fornecedor.
- `needs_structural_review`: o candidato existe, mas a estrutura continua a
  falhar depois das normalizações permitidas pelo mecanismo.
- `awaiting_semantic_review`: existe candidato que passou as regras
  estruturais, ainda sem aprovação do significado ou da qualidade.
- `LOCALIZATION_SNAPSHOT_NOT_CURRENT` / `SNAPSHOT_CHANGED_DURING_READ`:
  os ficheiros não representam a mesma versão ou mudaram durante a leitura.
  Repetir só o diagnóstico, depois de concluído o ciclo.

## Verificação pelo GitHub Actions

Consultar o último relatório de saúde da ViveLaVita e o comprovativo público
do ciclo atual. Distinguir a disponibilidade de candidatos do total efetivo
de traduções validadas e publicadas. Só o [procedimento delegado](NIGHT_REVIEW.md)
pode promover decisões incrementais. O diagnóstico é de leitura.

## Fechar só os pares que faltam

Usar a fila privada já gerada na VPS para confrontar o nome e a descrição PT
com o candidato. Distinguir falta de candidato, correções estruturais e revisão
de significado. Registar uma decisão editorial explícita por par, vinculada à
origem atual, ao candidato e ao texto final que foi efetivamente lido.
Manter as correções editoriais existentes e a evidência da aprovação inicial.
Em revisão contínua, manter apenas decisões ativas no manifesto corrente,
sem exceder o seu limite, preservando o histórico original na evidência
privada e sem trocar os hashes de decisões antigas. Confirmar previamente
que o mecanismo existente preserva os aprovados ainda válidos e promover
pelo fluxo autorizado, nunca por este diagnóstico.

Não confundir geração automática de candidatos com aprovação automática.
Até à revisão, a ficha continua na montra em PT e não entra como tradução
indexável nos outros idiomas. Não é necessário redeploy para diagnosticar um
texto pendente nem retraduzir todo o catálogo para o resolver.

Para o ciclo incremental, o responsável autorizou em 30 de dezembro de 2026
a revisão semântica individual delegada a IA e a promoção automática apenas
de decisões validadas. Ver [procedimento e limites](NIGHT_REVIEW.md).
A aprovação inicial e as exceções continuam separadas.
