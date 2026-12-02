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
- Estado do gate: preflight REA aprovado (relatório interno pass=true); Contract aprovado e Media ainda em execução na CI #46978583171, para ceff8bcc4f5c9363cf713ffde7d320aa00b7ea37. Não instalar antes de Media verde e autorização explícita da Etapa 4.

## Evidência REA verificada (02/12/2026, 21:51 UTC)

[Execução #46978768154](https://github.com/martaxi-boss/VPS/actions/runs/46978768154), artefacto Ferrari 15657384744. Resultado interno do cenário: pass=true, project_mutations=0, install_attempted=false, public_route_changed=false. /srv/projects/Vivoapk ausente; quatro serviços antigos/candidatos ausentes e inativos; zero mounts dedicados e zero entradas inesperadas no diretório jellyfin-server; ACME e secrets preservados. Nginx e PostgreSQL ativos, nginx -T válido, configuração DuckDNS presente, referência ao socket anterior ainda presente (substituir apenas na Etapa 4). Listener 18096 livre, arquitetura x86_64. Disco livre antes/depois 30961909760 bytes; RAM disponível 6495469568 bytes. Nenhuma limpeza destrutiva necessária. Não é uma certificação do host inteiro nem aceitação do serviço instalado.
