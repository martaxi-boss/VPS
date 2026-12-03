# VivoAPK — gate pré-instalação e estado de aceitação — 03/12/2026

## Estado vigente único — 03/12/2026, 17:19 UTC

**Candidato aprovado no GitHub; instalação na VPS NÃO AUTORIZADA.** Núcleo original Polyfin v0.101.1 incorporado no VivoAPK; referência de código `99191d8c53fdfb0912ddf870cbee97fd99e278f3`, branch `vivoapk/native-preflight-20261203`. [CI #47156975081](https://github.com/martaxi-boss/Vivoapk/actions/runs/47156975081) completa e verde; [artefacto #15754165940](https://github.com/martaxi-boss/Vivoapk/actions/runs/47156975081/artifacts/15754165940) amd64 publicado com checksums e proveniência. Nenhuma nova medição real, alteração na VPS ou aceitação nas apps. O último runtime comprovado continua o bridge a0f085a85c69ae7fd1e05732dfe021edf9030a04 (REA #47110895240); não reinstalar ou recuperar bridge, PINK ou bb9e847. A arquitetura anterior fica exclusivamente como recuperação até aceitação.

- A revisão de código e pacote está concluída nos testes executados. Teste sintético: 236790 entradas, 20,02 s, 131431447 bytes de base, 410744 KiB de pico RSS. Não são medições da VPS.
- Próximo gate: arranque completo em ambiente descartável e pré-gate VPS exclusivamente de leitura, validação do pacote e preparação privada de recuperação. Só depois de aprovação e autorização de instalação, aceitação real; só depois desta, promoção e limpeza definitiva do legado. Não executar ordens históricas nem confundir código aprovado com produção.

[Relatório final de auditoria e gate obrigatório](https://github.com/martaxi-boss/Vivoapk/blob/d7e3a4a60663a5f316d51a618e6348fa887ee57b/docs/AUDITORIA_FINAL_GITHUB_20261203.md). Não executar instalação ou pedidos históricos. Preservar serviço atual, dois tokens/cofres, configurações e dados; schema dedicado, role restrita, sem segundo PostgreSQL, sem mudanças globais. Pré-gate exclusivamente de leitura por Ferrari/REA, validação do ZIP e checksums, configuração POLYFIN_*, compatibilidade de Web/FFmpeg/ffprobe e recuperação privada; não criar pedido de instalação. Aceitação real só após autorização e gate. O alinhamento atual é documental, não alinhamento de runtime.

## Histórico imutável

[Pré-gate anterior completo](https://github.com/martaxi-boss/VPS/blob/0c2a1d694e52608677b33559f11ca49180fafcdf/docs/vivoapk/PREINSTALACAO_20261202.md). Não instalar enquanto o gate e autorização não forem satisfeitos.
