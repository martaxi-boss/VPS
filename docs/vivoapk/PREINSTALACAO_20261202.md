# VivoAPK — gate pré-instalação, 02/12/2026

Produto: martaxi-boss/Vivoapk
Candidato exato: `ceff8bcc4f5c9363cf713ffde7d320aa00b7ea37`
[Commit](https://github.com/martaxi-boss/Vivoapk/commit/ceff8bcc4f5c9363cf713ffde7d320aa00b7ea37)
[CI](https://github.com/martaxi-boss/Vivoapk/actions)
Infraestrutura: martaxi-boss/VPS. Fonte de verdade: BOOTSTRAP do produto. Branches main e vivoapk/authorized-http-media-20261126 confirmadas no mesmo candidato.

## Antes da Etapa 4

- Contract e Media do mesmo SHA obrigatoriamente verdes. A CI do candidato gera um artefacto binário amd64 com SOURCE_COMMIT e SHA256SUMS; comparar ambos antes de instalar. FFmpeg 9.1 e Jellyfin Web 12.4 oficiais permanecem pinados e separados. Não instalar agora.
- Pedido Ferrari/REA `vivoapk-preinstallation-hygiene-alignment-20261202`: verificar ausência de VivoAPK e dos serviços antigos/dedicados, ausência de mounts e de listener 18096, saúde dos serviços partilhados, arquitetura, espaço e diretórios protegidos. Única mutação permitida: rmdir de /srv/projects/Vivoapk se for exatamente um diretório real, vazio, sem mounts e com os demais guardas verdes. Não remover arquivos, segredos, certificados, bases ou outros projetos. Em caso de resíduo inesperado, bloquear e relatar; não contornar.
- Sem nova instalação, não há commit a comparar em runtime. Alinhamento prévio significa candidato pinado e estado sem versão antiga, e não sincronização de código já instalado.
- Etapa 4: configuração privada estável, proxy loopback com Nginx a sobrescrever X-Real-IP, sem exposição do listener, sem alterar configuração partilhada desnecessariamente. Validação real de origem, apps, codecs, recursos, rollback e Stop antes de abrir produção.
- Estado inicial do gate: CI nova e preflight REA pendentes. Não declarar limpeza/aceitação sem resultado interno pass=true.
