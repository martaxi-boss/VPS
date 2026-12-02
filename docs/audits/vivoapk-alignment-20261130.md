# VivoAPK — auditoria de higienização e alinhamento, 2026-11-30

Evidência: [Ferrari/REA r494, run 46474007494](https://github.com/martaxi-boss/VPS/actions/runs/46474007494), pedido commit 72d94f012036118321d0c986688898390ff05d7a. Resultado estruturado devolvido pela VPS, processo exit 0. Não é uma autorização de ativação.

## Produção efetivamente verificada
- Backend: 38e8cd6df8e05da34cae05b9bbcc67f91a368b04; HEAD, cwd e checkout limpo coincidem com a referência.
- Plugin de produção: referência de código b24fbfe6bd259928005a6a1587f07da847a3e145; DLL instalada SHA256 b058f358cdf727b39c0e5d7e35bed6dbc13df5a37b6db58ceae0541f0639240e, igual ao pin.
- Backend e Jellyfin: HTTP 200 nos sockets locais. PostgreSQL pronto, Nginx ativo. Os quatro serviços conservaram estado e PID.
- NativePresentation=false, NativeProgressivePlayback=false. Serviços antigos pink-iptv-backend e pink-vpn inativos.
- 33 900 060 672 bytes livres antes/depois; 2902 entradas no scan de caches, concluído sem truncagem; zero ficheiros elegíveis apagados. Inventário: 25 revisões native-release-stage e 20 native-presentation-stage; zero entradas não classificadas. Preservados rollback, reservas, dados, credenciais e provas. Sem reinício, sem pedido de media, sem promoção.

## Desenvolvimento não promovido
- HEAD observado: 0e184725b6865d805a670ecf71f8cb2ab297b42f. Aplicação candidata: 68f6496116c3ebcc24b222ea716b14bfdd1efd0a. DLL ordinária 63e315e53edb1dce960a80387a13918cee4228159edcf041f0c612dec930fdc1.
- main 3e8abda2b922e24541ee5449c257757b2e9f9385 e branch candidata divergem: 223 commits exclusivos da candidata, 128 exclusivos de main. Não fazer merge/reset forçado.
- [Ciclo nativo isolado](https://github.com/martaxi-boss/Vivoapk/actions/runs/46472393735): live, progressive e finite passaram.
- [Ferrari r493](https://github.com/martaxi-boss/VPS/actions/runs/46473359941): prova real isolada oficial Web, episódio 720p desktop/mobile 9.215/9.992 s, Live TV 720p 9.344/9.488 s, imagem/áudio, Stop 204; filme HEVC original 4K por transferência nativa (206, não certificação de aparelho físico); cartazes, informações e guia de 20 programas na amostra. DB/processos/ficheiros temporários removidos, serviços preservados. Sem ativação.
- [Integração completa candidata](https://github.com/martaxi-boss/Vivoapk/actions/runs/46471719442) ainda em curso no momento da auditoria; não promover antes de aprovação do integrado, revisão dos pins/rollback e autorização do gate de release. Nenhum aparelho físico certificado. Conversão 4K HEVC→H264 não sustentada nos ensaios anteriores.

Não apagar as 45 revisões sem inventário de referências de rollback e evidências. Não alterar configuração ativa para forçar igualdade com a branch experimental.


## Atualização de alinhamento — 01/12/2026, transição VivoAPK

A ordem de desenvolvimento baseada no plugin está congelada; consultar o [novo contrato BOOTSTRAP](https://github.com/martaxi-boss/Vivoapk/blob/2089886610ef644cd1d67448c5ece7b00385729f/BOOTSTRAP.md). A arquitetura futura é uma interface mínima Xtream Codes ↔ API Jellyfin, estudada a partir do Polyfin, sem instalar o servidor Jellyfin original ou o Polyfin integral. Não há implementação nova instalada.

A última prova efetiva é [r546](https://github.com/martaxi-boss/VPS/actions/runs/46754670750): recibo r542 SHA256 c68f3f3d6b79b441b9658e6b7afbf8c19c0a6532f90c9ce92fa0ae46df99380d e DLL SHA256 6356fcccff1d5e462c59cfee55c15f30df61d4feda0a09ea75ebda9a56a21a17 inalterados; quatro serviços ativos; zero mutações, reinícios ou media. [r545](https://github.com/martaxi-boss/VPS/actions/runs/46753938007) não ativou a versão candidata por reserva de espaço insuficiente. Não executar novamente essa ativação nem criar snapshots integrais. Dois snapshots completos ocupavam 7.075.311.616 bytes alocados na observação; dez árvores de staging e uma pasta pre-restore permaneciam. Não foi feita limpeza física: a remoção anterior foi bloqueada pela ferramenta, e não há prova de ausência de todas as dependências. Preservar dados ativos e recuperação necessária, não contornar bloqueios nem modificar outros projetos. O alinhamento documental não constitui promoção ou limpeza física da VPS.

VivoAPK: commit operacional 2089886610ef644cd1d67448c5ece7b00385729f, main 81a8e27d2d8149915f2749ccd986b505b9fa0de3, árvore idêntica 3f56f483f4ffae02f326b1971ba91f840fef43e5. Nenhum novo pedido de execução na VPS nesta atualização.


## Atualização de 02/12/2026 — limpeza manual parcial

O proprietário executou a retirada do conteúdo data/config do snapshot anterior r539 pelo ConnectBot. As capturas apresentadas mostram `Limpeza concluida.`, 3,28 GiB libertados, ocupação do disco de 78% para 74%, 20G livres (valores arredondados), e os quatro serviços jellyfin-pink, vivoapk-backend, nginx e postgresql ativos. A recuperação ativa r542 foi conservada pelo comando. Não houve nova implantação. Não se trata de execução REA nem de nova verificação dos hashes. Restam 3,6G na pasta backups, 3,5G de dados nativos, 1,6G na pasta .vivoapk-prerestore-27e5960d977bacf7, 295M e 245M nas duas pastas de staging. Dependências dos restantes resíduos ainda por verificar; não apagar por suposição. Higienização física parcial, sem alteração da arquitetura ativa.

VivoAPK alinhado documentalmente: branch operacional 6312253b9c38a5a67871c3c298c3915f77e39b7a, main cf65e2d0e411523d5c3bb193be173e76ef87a97f, árvore 04dc4c4253247eb258de4320d9a6dd7503c8f438. A implementação autónoma pretendida não foi instalada.


## Ordem do proprietário de 02/12/2026 — desinstalação prévia integral

O proprietário autorizou a retirada da arquitetura antiga antes da instalação da nova, aceitando indisponibilidade temporária do serviço IPTV. A recuperação r542 deixou de ser obrigatória para migração. Âmbito: serviços exclusivos jellyfin-pink e vivoapk-backend, binários, plugin, catálogo, metadados, dados nativos, backups, pré-restauros, staging e caches exclusivos. Não modificar subscrições Mega OTT nem apagar credenciais necessárias, TLS, DuckDNS, configuração de encaminhamento indispensável ou infraestrutura partilhada (Nginx, PostgreSQL, SSH, GitHub/Ferrari/REA e outros projetos). Validar dependências e utilizar procedimento permitido, sem contornar bloqueios anteriores. A rotina de higiene VPS-SAFE-HYGIENE-050 tem âmbito de cache fixo e não autoriza a desinstalação integral; as rotinas anteriores de retirada PINK não são rotinas de desinstalação do atual VivoAPK.

Execução física da desinstalação não efetuada nesta atualização. Última prova: capturas do proprietário após remoção r539, 20G livres, quatro serviços ativos, 9,7G nos dois diretórios antigos. Contrato VivoAPK: branch 2efca370648dbbff129f3adaf1debd12523e8327, main 2a0456debe5269c0a3d02c2a79811098f9b767f3, árvore f56f22a6d114e981c35f9fa5a79f0ef50a1cd96e. Não reativar arquitetura anterior, não gerar backups completos e não declarar a VPS limpa sem confirmação.


## Desinstalação executada em 02/12/2026 — evidência do proprietário

O proprietário apresentou captura do ConnectBot após execução do bloco de desinstalação das 00:12 (hora do telefone), com remoção dos links de arranque das unidades jellyfin-pink.service e vivoapk-backend.service, eliminação dos diretórios dedicados ao VivoAPK e conteúdos Jellyfin (preservados acme e secrets), remoção dos ficheiros das unidades e daemon-reload. Nginx -t passou e Nginx e PostgreSQL devolveram active. df -h /: 72G totais, 43G usados, 29G livres, 60% de ocupação. A prova anterior à limpeza mostrava 16G livres e 78% de ocupação.

A implantação antiga r542 foi retirada no âmbito dos diretórios dedicados. O workflow .github/workflows/jellyfin-pink-first-deploy-20261122.yml foi retirado da árvore corrente na revisão 711d8de64fd52ec18db95aa687547ad2291be144. A árvore atual do VivoAPK conserva exclusivamente contrato, documentação e .gitignore; 139 ficheiros antigos retirados dos ramos de trabalho sem reescrever histórico. Branch 7f209fb31e883061383a6308ca17474d886a9514, main 9183f1a580afbd2e7c6defb05554acb2683d7e90, árvore idêntica 6b0770fa3b7f0ebe25e50ef65aaaecc1e314f86a.

Prova fornecida pelo proprietário; não foi realizada nova execução REA nem auditoria independente integral do host, bases de dados individuais do PostgreSQL partilhado ou resíduos exteriores aos diretórios eliminados. ACME, secrets, DuckDNS, TLS e infraestrutura partilhada preservados pelo âmbito do comando. A antiga rota Nginx pode apontar para socket inexistente; só ligar ao novo conector quando estiver pronto. Sem reinstalação ou novo conector, IPTV temporariamente indisponível. Não reativar a arquitetura anterior. Não apagar infraestrutura partilhada por suposição.
