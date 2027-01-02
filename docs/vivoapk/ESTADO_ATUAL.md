# VivoAPK na VPS

A [versão 230b537](https://github.com/martaxi-boss/Vivoapk/commit/230b537db35e41deed006d6c59cc86d6763ce34f) entrou em serviço em 2 de janeiro de 2027 às 13h32 UTC. A lista «Continuar a ver» agrupa leituras e filtra episódios pela série atual. A paginação respeita o número de títulos disponíveis. O login Mega OTT, os limites de ligação, os leitores, a configuração e as oito migrações mantêm-se.

## Instalação e recuperação

O [pacote validado](https://github.com/martaxi-boss/Vivoapk/actions/runs/53296207544) corresponde ao executável da [entrega](https://github.com/martaxi-boss/VPS/actions/runs/53304289671). A [verificação do recibo](https://github.com/martaxi-boss/VPS/actions/runs/53304505296) confirmou 44 controlos. Não houve atividade de dispositivos nos sete minutos anteriores nem ligações ou processos auxiliares do leitor nas seis amostras. O instalador preservou b4759d4, verificou a cópia e repetiu os controlos de atividade antes da troca e do reinício exclusivo do VivoAPK. Retirou os ficheiros temporários da entrega.

## Verificação às 13h34 UTC

A [auditoria independente](https://github.com/martaxi-boss/VPS/actions/runs/53304560544) passou os [59 controlos](https://github.com/martaxi-boss/VPS/actions/runs/53304683972). O executável em memória, a cópia de recuperação e a Web local e pública coincidiram com os valores aprovados. PostgreSQL e Nginx estavam ativos. Não havia bloqueios em espera, erros nas fontes ativas, reinícios automáticos ou ficheiros parciais antigos. O disco tinha 26,96 GB livres. O catálogo manteve os mesmos totais antes e depois da instalação e durante a auditoria.

| Filmes | Séries | Canais | Programas | Migrações |
| ---: | ---: | ---: | ---: | ---: |
| 285 122 | 114 079 | 41 582 | 0 | 8 |

As nove sondagens feitas a partir da VPS devolveram HTTP 200. A mediana do tempo total foi de 0,84 ms na API local, 61,94 ms na API pública e 84,06 ms na página Web pública. O diário do serviço devolveu zero linhas no intervalo consultado. Estas medições não cobrem a experiência nos aparelhos.

## Limites dos testes

Os [testes do cliente](https://github.com/martaxi-boss/Vivoapk/pull/77/checks) usaram vídeos sintéticos. O [Android emulado](https://github.com/martaxi-boss/Vivoapk/actions/runs/53286637561/job/165047114117) mostrou português no arranque em Auto, a 4 Mbps e a 175 kbps com as pistas localizadas. A 175 kbps com extração pendente, a legenda continuou indisponível. O sistema Android pode rodar brevemente no primeiro regresso à ficha. Falta a aceitação em aparelhos físicos. Na Samsung, a extensão Tizen requer assinatura e instalação locais.

O [manifesto](https://github.com/martaxi-boss/Vivoapk/blob/main/docs/CANDIDATO.json), o [estado do projeto](https://github.com/martaxi-boss/Vivoapk/blob/main/docs/ESTADO_PRODUCAO.md), o [registo anterior](https://github.com/martaxi-boss/VPS/blob/bdca26031b4496250d5e54ad6a36d87ebc65c876/docs/vivoapk/ESTADO_ATUAL.md) e o [histórico](../VIVOAPK-HISTORICO-FERRARI.md) conservam a proveniência.
