# VivoAPK — instalação 46546849308 e limites reais dos cartazes

Fonte de verdade: [BOOTSTRAP operacional](https://github.com/martaxi-boss/Vivoapk/blob/vivoapk/authorized-http-media-20261126/BOOTSTRAP.md).

As capturas de 01/12 00:21–00:22 rejeitaram a apresentação anterior. O login às 00:21 foi confirmado. A observação da nova correção na app permanece pendente.

## Instalação confirmada

- Execução: https://github.com/martaxi-boss/VPS/actions/runs/46546849308
- Pedido: `25d90fad995427b95b196024eaf0ec260989ccd4`.
- REA exit0; completed=true; journal_phase=committed; production_activation=true; plugin_only=true; rolled_back=false; four_services_active=true.
- Snapshot, journal anterior e recibo anterior preservados.
- Núcleo 2820/Web 2348 originais, backend e qualidade preservados; zero ensaios do player.
- Plugin fonte `643819777d23262ea8e0723594850f0baccb0e56`.
- Plugin SHA256 `685e9b83ceda65bd0c5fb4c128913066e7d625a9fa9c6cddbd1fbd3f342f8060`.
- Backend fonte `7988e572bd520add3129b5110c0b81dce23a1fa2`, 75 ficheiros, digest `691722ed6b0412c1b31d48df4fd15732292e48da5829c6f323c5f623a18da849`.
- Adaptador `58934465fe5f31294853cd174f71cf07d5f36bda`.
- Recibo VPS `/srv/projects/Vivoapk/ACTIVE_RELEASE.json`, SHA256 `5c26cae5cc4f2ec0fa4d0fae51a66c8479bfcfc1ec4ad423850f2f748bff3d4e`.
- Compilação/autorização: 46546521000; adaptador: 46546769857, ambos PASS.
- Artefacto exterior SHA256 `e41f49bee279ecc3003a1e665140861afe4fafedff14c89f2cf84ebb32508dcf`; ZIP exterior/interior íntegros.
- Branch operacional documentada `36a09b3a9bed6793a3d908c0f2ffa35bbe800094`.
- Main alinhada por snapshot `f8f51f05404e3b53f08f589d75207041703928d4`, árvore comum `212dbbcb2f8493aaff8aa8b41a59d53014ea7b89`, sem merge de código antigo.

A alteração permite metadados de imagens apenas nos containers Filmes/Séries e usa os providers originais com prioridade High. Os metadados dos filmes/séries continuam bloqueados, as permissões das contas intactas. Capas efetivamente geradas ainda não observadas após esta instalação.

## Prova dos títulos concretos

[Diagnóstico 46545736109](https://github.com/martaxi-boss/VPS/actions/runs/46545736109) e [fichas 46546052388](https://github.com/martaxi-boss/VPS/actions/runs/46546052388), REA exit0: 2K_Love_Story, Lovenia e Anissa vieram com os campos de cartaz vazios na lista e ficha detalhada. 2 Hearts forneceu imagem válida de 69.162 bytes, HTTP 200; cartaz local e visível na captura. Não extrapolar para todos os itens vazios, não inventar cartazes e não afirmar que esperar completa imagens ausentes na origem.

Contexto de proprietário validado por reserva nativa, autenticação normal pelo backend e verificação da subscrição na origem. Native HTTP access não foi testado nessas provas; não confundir com aceitação final na app. A tentativa 46545466307 não conseguiu contexto HTTP nativo utilizável; não conclui falta de login do utilizador.

Depois do reinício, é necessário novo login na aplicação oficial para reconstruir o snapshot Mega OTT guardado apenas em RAM. Isso não explica os campos de cartaz vazios nos três títulos de origem. Validação final exclusivamente na app oficial. Não repetir instalação/higiene.

Preparação e execução pelo Ferrari/REA; integração de pins e publicação GitHub pelo conector.
