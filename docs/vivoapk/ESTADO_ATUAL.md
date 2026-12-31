# VivoAPK na VPS

A versão [c1c8fc7](https://github.com/martaxi-boss/Vivoapk/commit/c1c8fc7aa1297abae9497e9f21d59255e02eafa9) serve os menus e a correção de legendas do Web alojado na LG. O leitor usa a pista escolhida na ficha e distingue as línguas do som e das legendas. Quando não há fotografia, o cartão do elenco dá acesso à ficha pelo nome. A Samsung recebe os estilos compatíveis. A atualização contínua das legendas e os painéis completos no Tizen requerem o pacote com extensão, assinatura e instalação locais.

A [instalação](https://github.com/martaxi-boss/VPS/actions/runs/52984039926) passou 28 verificações em 2026-12-31. O processo confirmou uma janela sem atividade recente, sem ligações pendentes ou estabelecidas e sem processos auxiliares do VivoAPK. Guardou o executável 878d666 antes da troca, voltou a verificar a disponibilidade e reiniciou apenas o VivoAPK. O pedido utilizou o [pacote validado](https://github.com/martaxi-boss/Vivoapk/actions/runs/52979260454).

A [auditoria independente](https://github.com/martaxi-boss/VPS/actions/runs/52984294995) passou 39 verificações. Confirmou o processo ativo, a cópia anterior e os scripts de menus e de legendas locais e públicos. Confirmou também as regras para televisores na resposta pública e local de Branding. Os resultados de reprodução provêm de [ensaios com conteúdo sintético](https://github.com/martaxi-boss/Vivoapk/actions/runs/52974813624). Falta a verificação nos aparelhos físicos.

Às 14:45 UTC, todas as fontes ativas tinham sido atualizadas nas últimas 13 horas e indicavam zero erros. Filmes, Séries e TV ao vivo tinham registos disponíveis.

A consulta de leitura confirmou a integridade das associações do catálogo. O PostgreSQL conservou as oito migrações e a aplicação não tinha pedidos em espera por bloqueios. A auditoria confirmou as cópias de recuperação e a remoção dos ficheiros temporários da instalação.

Na amostra das últimas oito horas, o serviço registou 0 erros e 3 avisos. Houve 3 cancelamentos ao listar o catálogo de TV. A contagem não permite determinar o efeito nos clientes.

O [manifesto](https://github.com/martaxi-boss/Vivoapk/blob/main/docs/CANDIDATO.json) e o [registo dos testes](https://github.com/martaxi-boss/Vivoapk/blob/main/docs/ESTADO_PRODUCAO.md) conservam a proveniência. O [estado anterior](https://github.com/martaxi-boss/VPS/blob/8d7491b2a890437230b3b081917db12855b518f7/docs/vivoapk/ESTADO_ATUAL.md) identifica a auditoria de 878d666. Os [relatórios históricos](../VIVOAPK-HISTORICO-FERRARI.md) conservam as intervenções anteriores.
