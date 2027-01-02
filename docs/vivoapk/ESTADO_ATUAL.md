# VivoAPK na VPS

A [versão 64b61e8](https://github.com/martaxi-boss/Vivoapk/commit/64b61e8d23fa56298a4601f85e704309d0b6d81d) entrou em serviço em 2027-01-01 às 23:07:06 UTC. Corrige a retoma de filmes e episódios, o regresso à biblioteca e o lado dos menus no Android. Também permite terminar uma sessão antes da primeira reprodução. Mantém o login Mega OTT, o leitor Jellyfin e as correções de legendas.

## Acompanhamento de 2 de janeiro de 2027

A [nova auditoria de leitura](https://github.com/martaxi-boss/VPS/actions/runs/53226618465) e a [verificação do recibo](https://github.com/martaxi-boss/VPS/actions/runs/53226740310) confirmaram os 56 controlos às 01:01:53 UTC. A versão 64b61e8 e a recuperação coincidem com o manifesto. As fontes ativas tinham sido atualizadas nas últimas 13 horas e indicavam zero erros. O catálogo tinha 285 071 filmes, 114 056 séries e 41 627 canais. Não havia bloqueios em espera no PostgreSQL nem ficheiros parciais antigos. O disco tinha 27,13 GB livres.

As nove sondagens feitas a partir da VPS responderam com HTTP 200. A mediana do tempo total foi de 1 ms na API local, 102,75 ms na API pública e 246,07 ms na página Web pública. A consulta ao diário do serviço desde a instalação devolveu zero linhas. A amostra não permite tirar conclusões sobre erros durante reproduções em dispositivos reais.

## Instalação e recuperação

A [entrega](https://github.com/martaxi-boss/VPS/actions/runs/53213786209) usou o [pacote validado](https://github.com/martaxi-boss/Vivoapk/actions/runs/53204402968). A [verificação do resultado](https://github.com/martaxi-boss/VPS/actions/runs/53213954832) confirmou 41 controlos. Não havia atividade recente em sete minutos, ligações estabelecidas ou pendentes nem processos auxiliares do leitor nas seis amostras. O instalador guardou a versão 47b1b29, confirmou o seu SHA-256 e voltou a verificar a ausência de atividade antes da troca e do reinício exclusivo do VivoAPK.

O catálogo manteve 285 071 filmes, 114 053 séries e 41 627 canais. Permaneceram as mesmas oito migrações. Os ficheiros temporários da entrega foram retirados.

## Auditoria independente

A [auditoria de leitura](https://github.com/martaxi-boss/VPS/actions/runs/53214013136) e a [conferência do resultado](https://github.com/martaxi-boss/VPS/actions/runs/53214116874) confirmaram 56 controlos às 23:08:34 UTC, incluindo o executável ativo, as cópias de recuperação, o serviço, o catálogo, PostgreSQL, Nginx e os ficheiros Web locais e públicos. O disco tinha 27,10 GB livres nessa medição. O servidor conserva as cópias de recuperação.

Os [testes dos clientes](https://github.com/martaxi-boss/Vivoapk/pull/70/checks) usaram dados sintéticos e simuladores. O Android pode rodar brevemente no regresso à ficha. Falta a aceitação em aparelhos físicos. Na Samsung, a extensão Tizen requer assinatura e instalação locais.

O [manifesto](https://github.com/martaxi-boss/Vivoapk/blob/main/docs/CANDIDATO.json), o [estado do projeto](https://github.com/martaxi-boss/Vivoapk/blob/main/docs/ESTADO_PRODUCAO.md), o [registo anterior](https://github.com/martaxi-boss/VPS/blob/02bc96d5e051f75aaa95c450cc0154f357964592/docs/vivoapk/ESTADO_ATUAL.md) e o [histórico](../VIVOAPK-HISTORICO-FERRARI.md) conservam a proveniência.
