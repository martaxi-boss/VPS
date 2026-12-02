# VivoAPK — gate pré-instalação, 02/12/2026

Produto: martaxi-boss/Vivoapk
Candidato exato: `164633fe0f3d629ee0137f305d3d4a45fbca4c09`
[Commit](https://github.com/martaxi-boss/Vivoapk/commit/164633fe0f3d629ee0137f305d3d4a45fbca4c09)
[CI](https://github.com/martaxi-boss/Vivoapk/actions)
Infraestrutura: martaxi-boss/VPS. Fonte de verdade: BOOTSTRAP do produto. Branches main e vivoapk/authorized-http-media-20261126 confirmadas no mesmo candidato.

## Antes da Etapa 4

- Contract e Media do mesmo SHA obrigatoriamente verdes. A CI do candidato gera um artefacto binário amd64 com SOURCE_COMMIT e SHA256SUMS; comparar ambos antes de instalar. FFmpeg 9.1 e Jellyfin Web 12.4 oficiais permanecem pinados e separados. Não instalar agora.
- Pedido Ferrari/REA `vivoapk-preinstallation-hygiene-alignment-20261202`: verificar ausência de VivoAPK e dos serviços antigos/dedicados, ausência de mounts e de listener 18096, saúde dos serviços partilhados, arquitetura, espaço e diretórios protegidos. Única mutação permitida: rmdir de /srv/projects/Vivoapk se for exatamente um diretório real, vazio, sem mounts e com os demais guardas verdes. Não remover arquivos, segredos, certificados, bases ou outros projetos. Em caso de resíduo inesperado, bloquear e relatar; não contornar.
- Sem nova instalação, não há commit a comparar em runtime. Alinhamento prévio significa candidato pinado e estado sem versão antiga, e não sincronização de código já instalado.
- Etapa 4: configuração privada estável, proxy loopback com Nginx a sobrescrever X-Real-IP, sem exposição do listener, sem alterar configuração partilhada desnecessariamente. Validação real de origem, apps, codecs, recursos, rollback e Stop antes de abrir produção.
- Estado do gate: preflight REA #46978768154 aprovado (relatório interno pass=true) para o estado pré-instalação; a CI #46978583171 aprovou o candidato anterior ceff8bcc4f5c9363cf713ffde7d320aa00b7ea37. O novo candidato 164633fe0f3d629ee0137f305d3d4a45fbca4c09 corrige Android integrado e Search/Hints; Contract e Media da nova revisão são obrigatórios. Não instalar antes da CI verde e autorização explícita da Etapa 4.

## Evidência REA verificada (02/12/2026, 21:51 UTC)

[Execução #46978768154](https://github.com/martaxi-boss/VPS/actions/runs/46978768154), artefacto Ferrari 15657384744. Resultado interno do cenário: pass=true, project_mutations=0, install_attempted=false, public_route_changed=false. /srv/projects/Vivoapk ausente; quatro serviços antigos/candidatos ausentes e inativos; zero mounts dedicados e zero entradas inesperadas no diretório jellyfin-server; ACME e secrets preservados. Nginx e PostgreSQL ativos, nginx -T válido, configuração DuckDNS presente, referência ao socket anterior ainda presente (substituir apenas na Etapa 4). Listener 18096 livre, arquitetura x86_64. Disco livre antes/depois 30961909760 bytes; RAM disponível 6495469568 bytes. Nenhuma limpeza destrutiva necessária. Não é uma certificação do host inteiro nem aceitação do serviço instalado.

## Atualização após terceira auditoria

Apenas alinhamento documental do candidato, sem alteração da VPS ou do cenário REA histórico. O resultado de limpeza anterior continua evidência datada da infraestrutura, não validação do novo código. Verificar novamente os guardas da infraestrutura no início da Etapa 4 e instalar apenas o binário de SHA aprovado. Nginx sem logging de tokens, FFmpeg e FFprobe 9.1 pinados, proxy loopback e WebSocket preservados.
