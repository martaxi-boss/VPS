# VivoAPK na VPS

A [versão b4759d4](https://github.com/martaxi-boss/Vivoapk/commit/b4759d442aac0d6eefe0743b492ef82c85b49617) entrou em serviço a 2 de janeiro de 2027, às 03h23 UTC. No Jellyfin Android 2.7.3, a primeira escolha de legenda de um MKV com vídeo PNG no fim passa a respeitar a ordem do leitor. O servidor usa os dados disponíveis em memória para identificar o vídeo de uma subscrição, sem abrir uma ligação adicional só para essa tarefa. Mantém a retoma, o login Mega OTT, o leitor Jellyfin e os limites de ligação.

## Instalação e recuperação

O [pacote validado](https://github.com/martaxi-boss/Vivoapk/actions/runs/53232239333) e o executável da [entrega](https://github.com/martaxi-boss/VPS/actions/runs/53241516828) coincidem com o [recibo verificado](https://github.com/martaxi-boss/VPS/actions/runs/53280865960). Os 43 controlos passaram. As seis amostras registaram zero ligações estabelecidas ou pendentes, zero processos auxiliares do leitor e nenhum dispositivo ativo nos sete minutos anteriores. O instalador preservou a versão 64b61e8 e verificou o seu SHA-256. Repetiu o controlo de atividade antes da troca e do reinício exclusivo do VivoAPK. Retirou os ficheiros temporários da entrega.

## Verificação às 09h53 UTC

A [auditoria independente](https://github.com/martaxi-boss/VPS/actions/runs/53280946869) passou os [58 controlos](https://github.com/martaxi-boss/VPS/actions/runs/53281082154). O executável em serviço e os ficheiros Web locais e públicos coincidiram com a revisão aprovada. A cópia para recuperação contém o executável de 64b61e8. PostgreSQL e Nginx estavam ativos. Não havia bloqueios em espera, erros nas fontes ativas, reinícios automáticos do serviço ou ficheiros parciais antigos. O disco tinha 27,01 GB livres.

O catálogo conservou os mesmos totais antes da instalação, depois da troca e durante a auditoria.

| Filmes | Séries | Canais | Programas | Migrações |
| ---: | ---: | ---: | ---: | ---: |
| 285 099 | 114 067 | 41 580 | 0 | 8 |

As nove sondagens feitas a partir da VPS devolveram HTTP 200. A mediana do tempo total foi de 1,08 ms na API local, 249,09 ms na API pública e 89,31 ms na página Web pública. O diário do serviço devolveu zero linhas no intervalo consultado. Estas medições não cobrem a experiência de reprodução nos aparelhos.

## Limites dos testes

Os [testes do cliente](https://github.com/martaxi-boss/Vivoapk/pull/74/checks) usaram vídeos sintéticos. O [Android emulado](https://github.com/martaxi-boss/Vivoapk/actions/runs/53230000861/job/164840594714) mostrou português no arranque em Auto, a 4 Mbps e a 175 kbps com as pistas localizadas. A 175 kbps com extração pendente, a legenda continuou indisponível. O sistema Android pode rodar brevemente no primeiro regresso à ficha. Falta a aceitação em aparelhos físicos. Na Samsung, a extensão Tizen requer assinatura e instalação locais.

O [manifesto](https://github.com/martaxi-boss/Vivoapk/blob/main/docs/CANDIDATO.json), o [estado do projeto](https://github.com/martaxi-boss/Vivoapk/blob/main/docs/ESTADO_PRODUCAO.md), o [registo anterior](https://github.com/martaxi-boss/VPS/blob/23ab5702bb963628b17125e6ff0a325352bc94b8/docs/vivoapk/ESTADO_ATUAL.md) e o [histórico](../VIVOAPK-HISTORICO-FERRARI.md) conservam a proveniência.
