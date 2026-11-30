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
