# VivoAPK na VPS

A versão [878d666](https://github.com/martaxi-boss/Vivoapk/commit/878d666b6fa5ba4a2dc07c559614c0a1ce79f276) serve as três bibliotecas no Jellyfin Web e na LG. A aplicação Samsung com Web local recebe as regras visuais compatíveis. O painel completo requer a versão Tizen com a extensão e assinatura local.

A [instalação](https://github.com/martaxi-boss/VPS/actions/runs/52965286017) passou 27 verificações em 2026-12-31. O processo confirmou uma janela sem atividade recente, sem ligações pendentes ou estabelecidas e sem processos auxiliares do VivoAPK. Guardou o executável 88ce303 antes da troca, voltou a verificar a disponibilidade e reiniciou apenas o VivoAPK. O pedido utilizou o [pacote validado](https://github.com/martaxi-boss/Vivoapk/actions/runs/52960094080).

A [auditoria independente](https://github.com/martaxi-boss/VPS/actions/runs/52965524299) passou 38 verificações. Confirmou o processo ativo, a cópia anterior e os scripts de menus e de legendas locais e públicos. Confirmou também as regras para televisores na resposta pública e local de Branding. Os resultados de reprodução provêm de [ensaios com conteúdo sintético](https://github.com/martaxi-boss/Vivoapk/actions/runs/52952809524). Falta a verificação nos aparelhos físicos.

Às 12:35 UTC, o serviço tinha 3 contas comerciais e 4 dispositivos registados. As 3 fontes ativas tinham sido atualizadas nas últimas 13 horas e indicavam zero erros. A soma das subscrições deu 284 844 registos de filmes, 113 994 de séries e 41 732 de canais. O mesmo título pode constar de várias subscrições.

A consulta de leitura não encontrou chaves sobrepostas, conjuntos sem referência ou associações a um titular incorreto. O PostgreSQL conservou as oito migrações e a aplicação não tinha pedidos em espera por bloqueios. O serviço registava zero reinícios automáticos. O disco tinha 27,82 GB livres. A verificação encontrou 21 diretórios de recuperação e nenhum diretório temporário de instalação.

Na amostra das últimas oito horas, o serviço registou 0 erros e 3 avisos. Houve 3 cancelamentos ao listar o catálogo de TV. A contagem não permite determinar o efeito nos clientes.

O [manifesto](https://github.com/martaxi-boss/Vivoapk/blob/main/docs/CANDIDATO.json) e o [registo dos testes](https://github.com/martaxi-boss/Vivoapk/blob/main/docs/ESTADO_PRODUCAO.md) conservam a proveniência. O [estado anterior](https://github.com/martaxi-boss/VPS/blob/a2587fabd0a760907aa9a525aa6a25d5e13c21f3/docs/vivoapk/ESTADO_ATUAL.md) identifica a auditoria de 88ce303. Os [relatórios históricos](../VIVOAPK-HISTORICO-FERRARI.md) conservam as intervenções anteriores.

## Diagnóstico do leitor de TV em 31/12/2026

A [consulta da reprodução e dos créditos](https://github.com/martaxi-boss/VPS/actions/runs/52971584339) e a [consulta do índice da versão](https://github.com/martaxi-boss/VPS/actions/runs/52971882677) decorreram em modo de leitura. O caso observado usou reprodução direta, com áudio inglês e preferência de legendas em português. A preferência guardada, por si só, não identifica a faixa pedida em cada sessão.

O índice descrevia a faixa SubRip portuguesa na posição 6. A extração estava em espera e não havia texto pronto a servir para essa faixa. Existiam oito pessoas associadas ao título, sem retratos associados. A fonte opcional de retratos estava inativa. Estas consultas não alteraram o serviço, os dados dos utilizadores ou a configuração. Os pedidos de diagnóstico já concluídos foram retirados da árvore ativa.
