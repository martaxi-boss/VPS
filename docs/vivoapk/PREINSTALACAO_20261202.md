# VivoAPK — gate pré-instalação, 02/12/2026

## Consolidação das correções pré-instalação — 03/12/2026

**VPS continua bloqueada para instalação.** O trabalho corretivo está na branch [vivoapk/native-preflight-20261203](https://github.com/martaxi-boss/Vivoapk/tree/vivoapk/native-preflight-20261203); referência do procedimento f7526f424697d62eb6a415e5207af2c00a98df72, [CI agrupada #47146857351](https://github.com/martaxi-boss/Vivoapk/actions/runs/47146857351). Código comercial corrigido em 51584925bd0029ffd866d012a07cce05ef1d8887 e f8684f5da22cd09c64378366d038c08ec2eba236. [Consolidação](https://github.com/martaxi-boss/Vivoapk/blob/f7526f424697d62eb6a415e5207af2c00a98df72/docs/CONSOLIDACAO_PRE_INSTALACAO.md): migrações independentes, backup/restauro de base partilhada bloqueados, importação inicial diferida pelo scheduler nativo, limite concorrente de catálogos, COPY incremental, Retry-After persistente e autorização local limitada a 24 h sem confirmação. Integração pinada de Polyfin v0.101.1 e testes PostgreSQL/FFmpeg/escala, pacote apenas após CI. A primeira reconciliação validou 42 adaptações, mas o GitHub recusou alterações de workflows pelo runner; procedimento corrigido sem elevar permissões. A execução atual ainda não certificada. Preservar a arquitetura anterior apenas como recuperação, não executar a instalação nem tarefas históricas. Não há nova medição ou mutação real na VPS.


## Gate vigente — auditoria pré-instalação de 03/12/2026

**NÃO PROMOVER.** A referência vigente é o [relatório de auditoria VivoAPK/Polyfin/Jellyfin pinado](https://github.com/martaxi-boss/Vivoapk/blob/38f32fac35ba6d68bb70c5c6c28514cd55490111/docs/AUDITORIA_PRE_INSTALACAO_20261203.md). Candidato de código 291f585547bbeb25bf9065fbab37474af760e08a, CI [#47137594340](https://github.com/martaxi-boss/Vivoapk/actions/runs/47137594340) confirmada verde nos testes executados; não foi publicada uma build de instalação e não houve aceitação real. Revisão exclusivamente documental.

- Núcleo Polyfin integral v0.100.1 preserva 3589 de 3606 ficheiros originais, 17 modificados e 18 acrescentados. Upstream v0.101.1 traz correções de reprodução e segurança; compatibilizar antes de instalação, incluindo conflito de números das migrações 0299/0300. Não voltar ao bridge nem instalar a correção parcial bb9e847.
- Bloqueios: backup/restauro nativo não confinado ao schema partilhado (não permitir execução destrutiva); primeiro login aguarda importação completa e escala 236790 itens não certificada; cobertura de playback/PostgreSQL/FFmpeg incompleta; gestão de quota, revalidação e privacidade a validar sob concorrência; pacote e pré-gate VPS pendentes. Não confundir cache de origem de 2 GB com tamanho total. Não criar outro servidor ou base, não expor credenciais, preservar ambos os tokens, snapshot e serviço atual.
- Último runtime comprovado permanece a0f085a85c69ae7fd1e05732dfe021edf9030a04 (REA #47110895240), informação histórica, sem nova medição nesta auditoria. Nada foi instalado, apagado ou reiniciado. Esta indicação prevalece sobre instruções ou estados históricos abaixo. Não executar pedidos antigos. Alinhamento definitivo de código/runtime apenas após fechar os gates e aceitação autorizada.


## Substituição nativa em preparação — 03/12/2026

A arquitetura definitiva para a próxima revisão é exclusivamente o núcleo original Polyfin v0.100.1 incorporado no VivoAPK, conforme [BOOTSTRAP candidato pinado](https://github.com/martaxi-boss/Vivoapk/blob/291f585547bbeb25bf9065fbab37474af760e08a/BOOTSTRAP.md) e [estado técnico](https://github.com/martaxi-boss/Vivoapk/blob/291f585547bbeb25bf9065fbab37474af760e08a/docs/NUCLEO_POLYFIN.md). Branch `vivoapk/polyfin-core-20261203`, commit `291f585547bbeb25bf9065fbab37474af760e08a`. [CI #47135269411](https://github.com/martaxi-boss/Vivoapk/actions/runs/47135269411) confirmou o isolamento das duas origens, PostgreSQL 16 e sessões nativas. [CI #47137594340](https://github.com/martaxi-boss/Vivoapk/actions/runs/47137594340) valida a rotação e ainda não está certificada nesta revisão documental.

**Não confundir candidato com produção:** a última instalação comprovada é o bridge a0f085a85c69ae7fd1e05732dfe021edf9030a04 ([REA #47110895240](https://github.com/martaxi-boss/VPS/actions/runs/47110895240)); não é autorização para reinstalá-lo, nem nova medição de runtime. A correção parcial bb9e847 também não é candidata à promoção. Não recuperar arquiteturas antigas. Os registos abaixo são históricos; não executar novamente os pedidos concluídos.

### Guardas da passagem à VPS

- Aguardar CI verde do SHA exato e preparar pacote verificável do executável nativo, compatibilidade amd64, hash e dependências oficiais já disponíveis. Não instalar globalmente, criar segundo servidor, instância ou base PostgreSQL. Reutilizar o serviço existente e a rota HTTPS DuckDNS; conferir as guardas reais de infraestrutura e recurso antes de qualquer alteração.
- Preservar os dois tokens, o cofre, as configurações de proxy/TLS, a chave e o snapshot cifrado de sessões. Usar exclusivamente a autorização subscription_read. PostgreSQL externo existente, role restrita, schema nativo isolado e chave persistente; confirmar capacidade e migrações em ambiente controlado. Manter a recuperação anterior privada, sem copiar credenciais nem reativar sessões revogadas.
- Transição prevista: novo login único nas aplicações oficiais, sem copiar hashes/IDs incompatíveis. A aceitação real exige catálogo de uma subscrição própria autorizada, cartazes, guia quando disponível, filmes/séries/episódios, TV, reprodução/seek/Stop, reabertura e isolamento. Medir a escala de 163466 filmes, 65713 séries e 7611 canais, latência, RAM, disco e cache; CI sintética não certifica estes resultados. Remover resíduos da versão anterior apenas depois da aceitação e da garantia de recuperação. Não alterar a VPS nesta revisão documental.


Produto: martaxi-boss/Vivoapk
Candidato exato: `164633fe0f3d629ee0137f305d3d4a45fbca4c09`
[Commit](https://github.com/martaxi-boss/Vivoapk/commit/164633fe0f3d629ee0137f305d3d4a45fbca4c09)
[CI](https://github.com/martaxi-boss/Vivoapk/actions)
Infraestrutura: martaxi-boss/VPS. Fonte de verdade: BOOTSTRAP do produto. Branches main e vivoapk/authorized-http-media-20261126 confirmadas no mesmo candidato.

## Antes da Etapa 4

- Contract e Media do mesmo SHA obrigatoriamente verdes. A CI do candidato gera um artefacto binário amd64 com SOURCE_COMMIT e SHA256SUMS; comparar ambos antes de instalar. FFmpeg 9.1 e Jellyfin Web 12.4 oficiais permanecem pinados e separados. Instalar apenas no âmbito de aceitação autorizada na fase 4.
- Pedido Ferrari/REA `vivoapk-preinstallation-hygiene-alignment-20261202`: verificar ausência de VivoAPK e dos serviços antigos/dedicados, ausência de mounts e de listener 18096, saúde dos serviços partilhados, arquitetura, espaço e diretórios protegidos. Única mutação permitida: rmdir de /srv/projects/Vivoapk se for exatamente um diretório real, vazio, sem mounts e com os demais guardas verdes. Não remover arquivos, segredos, certificados, bases ou outros projetos. Em caso de resíduo inesperado, bloquear e relatar; não contornar.
- Sem nova instalação, não há commit a comparar em runtime. Alinhamento prévio significa candidato pinado e estado sem versão antiga, e não sincronização de código já instalado.
- Etapa 4: configuração privada estável, proxy loopback com Nginx a sobrescrever X-Real-IP, sem exposição do listener, sem alterar configuração partilhada desnecessariamente. Validação real de origem, apps, codecs, recursos, rollback e Stop antes de abrir produção.
- Estado do gate: fase 4 autorizada expressamente pelo proprietário. CI #46983504458 Contract e Media verdes para 164633fe0f3d629ee0137f305d3d4a45fbca4c09; pacote exato verificado e publicado na pré-release de aceitação pela execução #46988293433. Preflight REA anterior pass=true; novo pedido reconfirma os guardas antes de instalar, sem ativar a rota pública.

## Evidência REA verificada (02/12/2026, 21:51 UTC)

[Execução #46978768154](https://github.com/martaxi-boss/VPS/actions/runs/46978768154), artefacto Ferrari 15657384744. Resultado interno do cenário: pass=true, project_mutations=0, install_attempted=false, public_route_changed=false. /srv/projects/Vivoapk ausente; quatro serviços antigos/candidatos ausentes e inativos; zero mounts dedicados e zero entradas inesperadas no diretório jellyfin-server; ACME e secrets preservados. Nginx e PostgreSQL ativos, nginx -T válido, configuração DuckDNS presente, referência ao socket anterior ainda presente (substituir apenas na Etapa 4). Listener 18096 livre, arquitetura x86_64. Disco livre antes/depois 30961909760 bytes; RAM disponível 6495469568 bytes. Nenhuma limpeza destrutiva necessária. Não é uma certificação do host inteiro nem aceitação do serviço instalado.

## Atualização após terceira auditoria

Apenas alinhamento documental do candidato, sem alteração da VPS ou do cenário REA histórico. O resultado de limpeza anterior continua evidência datada da infraestrutura, não validação do novo código. Verificar novamente os guardas da infraestrutura no início da Etapa 4 e instalar apenas o binário de SHA aprovado. Nginx sem logging de tokens, FFmpeg e FFprobe 9.1 pinados, proxy loopback e WebSocket preservados.

## Estado atual após autorização da fase 4

Instalação privada concluída, sem ativação ou rota pública. [Recibo e próximo gate](ETAPA4_20261202.md) e [REA #46988646278](https://github.com/martaxi-boss/VPS/actions/runs/46988646278). As descrições de ausência do diretório Vivoapk acima são a evidência histórica pré-instalação; não repetir o pedido anterior de higienização sobre a instalação nova.
