# VivoAPK — pós-instalação, 04/12/2026

**INSTALADO E ATIVO — 13/13 verificações técnicas PASS. Aceitação real NOT_RUN.**

A instalação foi realizada pelo proprietário via ConnectBot; verificação posterior independente, somente leitura, [Ferrari/REA #47313607029](https://github.com/martaxi-boss/VPS/actions/runs/47313607029), [artefacto #15829344534](https://github.com/martaxi-boss/VPS/actions/runs/47313607029/artifacts/15829344534). Exit 0, pass=true, mutations=0 (escopo declarado). Quality gate Ferrari not_certified. Sem certificação de utilização real.

Referência única: [recibo pós-instalação VivoAPK](https://github.com/martaxi-boss/Vivoapk/blob/602c6fd13bfb3e918311ac3fffa6ebcf9fcc9459/docs/POS_INSTALACAO_20261204.md); [BOOTSTRAP atualizado](https://github.com/martaxi-boss/Vivoapk/blob/602c6fd13bfb3e918311ac3fffa6ebcf9fcc9459/BOOTSTRAP.md). Fonte c08eab1a6a01437e3be9d70e17915c0b487157ec; árvore nativa c9d51dec6613db67daa7c9e71d981d7a0273dff9; binário SHA256 824b03d6dec09edd4a48f976e4b380c49e12e8b251f0c9b043259d5d399ca0be.

- Serviço vivoapk-bridge.service ativo com executável nativo, PostgreSQL/Nginx ativos, PINK/backend/serviço antigo separado inativos; proxy original intacto, HTTPS e identidade local/pública coincidentes, Web oficial, rotas privadas anónimas recusadas, hardening/configuração privada verificados.
- PostgreSQL 16.15, autovacuum on, schema vivoapk_native proprietário vivoapk, 8/8 migrações válidas.
- Medição 10:12 UTC: projeto 400236544 bytes, conector nativo 62894080, estado 11149312, recuperação 14721024, disco livre 29985832960; memória atual 55676928 bytes, pico 837582848, limite 2147483648; reinícios 0. Tabelas/índices nativos 4251648 bytes, legados 201392128; base inteira 218848279. Não somar subtotais ao total nem inferir consumo sob carga.
- Recuperação do bridge comparada com os originais, staging de entrega nativo zero. Não apagar recuperação ou schema legado antes de aceitação; não reiniciar serviço por rotina. Aceitação real Mega OTT e apps originais Jellyfin pendente.

Pedido de leitura concluído retirado da fila ativa; evidência permanece no Git e Actions. Nenhuma escrita no runtime por esta atualização. Não executar pedidos antigos.

## Estado inicial de aceitação funcional — 04/12/2026, 10:18 UTC

[Ferrari/REA #47314627730](https://github.com/martaxi-boss/VPS/actions/runs/47314627730), [artefacto #15829732754](https://github.com/martaxi-boss/VPS/actions/runs/47314627730/artifacts/15829732754): relatório interno exit 0 e pass=true; transação somente leitura, schema vivoapk_native, sem mutações. Contas comerciais, logins bem-sucedidos, dispositivos, fontes, fontes importadas, filmes, séries, canais, categorias, referências de cartazes, detalhes, canais de guia e programas: todos 0. Fontes com erro 0; retry do fornecedor inativo, falhas registadas 0. A ausência de erros não prova a autenticação no fornecedor. Login, importação e reprodução continuam NOT_RUN / NOT_CONFIRMED. Não reutilizar sessão antiga nem importar credenciais; primeiro login de uma subscrição própria autorizada na aplicação Jellyfin original através de HTTPS. Nenhuma falha nova demonstrada, nenhuma alteração ao executável, base ou serviço. Pedido de leitura concluído retirado da fila.
