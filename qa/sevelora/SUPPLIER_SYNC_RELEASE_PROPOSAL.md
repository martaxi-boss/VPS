# Ensaios do sincronizador da Sevelora

A proposta inicial e os resultados anteriores estão no histórico Git. O estado operacional, o bloqueio de publicação, a recuperação e os critérios de confirmação do ciclo real estão em [manutenção](ops-maintenance.md). A [revisão incremental](../../google/sevelora/NIGHT_REVIEW.md) descreve o procedimento ativo.

## Âmbito dos ensaios

- `supplier_sync_plan.py`, `supplier_sync_files.py` e `supplier_sync_transaction.py` testam a preparação, as operações permitidas e a recuperação de uma alteração isolada do fornecedor. A publicação normal da aplicação deve preservar os scripts operacionais e o temporizador.
- `supplier_sync_midnight_rehearsal.py` e `supplier_sync_returning_rehearsal.py` simulam a atualização e o regresso de artigos. Um ensaio não comprova a execução do temporizador real.
- `supplier_sync_shadow_compare.mjs` permite comparar seletores com a mesma entrada num ambiente isolado. Não repetir a consulta ao fornecedor, exportar o feed nem misturar o seletor de ensaio com os caminhos ativos.
- Os exemplos de configuração e os testes ficam no repositório. Confirmar sempre a unidade carregada e as versões instaladas na VPS antes de qualquer intervenção.

A reposição, a exclusão mútua com as publicações e a recuperação privada dos textos aprovados estão implementadas. Conferir separadamente os artigos em falta por categoria, os textos recuperados e a cobertura válida nos quatro idiomas de destino. Um catálogo cheio, por si só, não certifica as traduções.
