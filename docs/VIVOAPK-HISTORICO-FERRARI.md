# VivoAPK — arquivo de pedidos históricos Ferrari

Higienização de 30/11/2026, depois da reposição do Jellyfin original r508. 498 pedidos históricos VivoAPK até r492 (13498818 bytes de conteúdo Git) foram retirados da árvore atual. **Não são apagados do histórico Git**; cada pedido e seu commit original continuam consultáveis em [árvore antes da limpeza](https://github.com/martaxi-boss/VPS/tree/7721ff00201eaa37cc76dc8346ff91f2af620464/ferrari-requests).

Os pedidos r493 e posteriores, pedidos sem revisão numérica reconhecida e todos os pedidos dos demais projetos foram preservados. Os backups, artefactos de execução e dados da VPS não são removidos por esta alteração. O workflow Ferrari executa apenas pedidos novos (diff A); uma remoção histórica não é uma nova instrução de execução.

Produção atual:
- [r508: restauração original Jellyfin](https://github.com/martaxi-boss/VPS/actions/runs/46521593674), relatório interno aprovado.
- [r509: alinhamento e inventário](https://github.com/martaxi-boss/VPS/actions/runs/46522788591).
- [Manifesto ativo VivoAPK](https://github.com/martaxi-boss/Vivoapk/blob/vivoapk/authorized-http-media-20261126/docs/ESTADO_PRODUCAO.md).

Não reexecutar pedidos antigos nem usar versões de core adaptado como instalação atual. Manter as referências de recuperação e a fonte de produção pinada.

O índice é documental e fica fora da pasta de pedidos executáveis. A primeira alteração de arquivo acionou a seleção de pedido, que recusou o ficheiro Markdown antes de SSH (run 46523206587). Nenhuma execução antiga foi enviada à VPS.
