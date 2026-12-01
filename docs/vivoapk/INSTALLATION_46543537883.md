# VivoAPK — correção instalada, aceitação visual pendente

Fonte de verdade: [BOOTSTRAP operacional](https://github.com/martaxi-boss/Vivoapk/blob/vivoapk/authorized-http-media-20261126/BOOTSTRAP.md).

A captura real do proprietário após a instalação anterior mostrou a página inicial com capas genéricas. A instalação anterior foi válida; a apresentação foi rejeitada.

A versão atual prioriza o registo das referências do catálogo e solicita as capas em falta ao provider original do Jellyfin, a partir de cartazes locais. O hook foi instalado; a geração de capas após o próximo login ainda não foi observada.

- Instalação REA: https://github.com/martaxi-boss/VPS/actions/runs/46543537883
- Pedido: `8a988e4f2eb9ad798d78e31282a9fc0cf8a6a078`.
- REA exit0; completed=true; journal_phase=committed; production_activation=true; plugin_only=true; rolled_back=false; four_services_active=true.
- Snapshot, journal anterior e recibo anterior preservados.
- Núcleo 2820/Web 2348 originais, backend e qualidade preservados; zero testes de player.
- Plugin fonte `180fc6e5b03d138f2586e9a12f07615b4c357912`.
- Plugin SHA256 `205e64684bbcf40102e733dd3510f406c83318f2b14a68fee4f064bd9b15e206`.
- Backend fonte `7988e572bd520add3129b5110c0b81dce23a1fa2`, 75 ficheiros, digest `691722ed6b0412c1b31d48df4fd15732292e48da5829c6f323c5f623a18da849`.
- Adaptador `fcb984dd95a45ee8e3d410a92d45e0c81b1efb70`.
- Recibo VPS `/srv/projects/Vivoapk/ACTIVE_RELEASE.json`, SHA256 `12ffbeaf07bb6770593a1bdd9212449097d684a19b7fa2b65ef0f6ce945af12f`.
- Compilação/autorização: 46543191195; adaptador: 46543365985, ambos PASS.
- Artefacto de instalação exterior SHA256 `18151f4456ad00bfceb28a7571127b360db5745c2d62fdcfbf83be973dc23f21`; ZIP exterior/interior íntegros.
- Branch operacional documentada `b8a2d6e20d392b96165ccc1e32068f412b0565bf`.
- Main alinhada por snapshot `bd12866cff02cdd53377d3414e100ada2941e79a`, árvore comum `13fb7f2faaec87337e61f0d3a633d99eca8ca4d0`; sem merge de código antigo.

A próxima ação é terminar sessão e entrar novamente na app oficial Jellyfin: o snapshot Mega OTT existe só em RAM e é eliminado pelo reinício. O token Jellyfin guardado não substitui esse login. Não reinstalar nem repetir higiene. A validação funcional/visual final continua exclusivamente na app oficial.

A consulta pesada 46540995579 falhou por timeout; as leituras limitadas 46541358682 passaram. A atualização externa de capas 46542133165 ficou bloqueada antes de alterações, queued=0, por ausência de sessão administrativa ativa. Não houve criação de chaves ou alteração de credenciais. O hook nativo instalado dispensa essa operação externa.

Patches preparados pelo Ferrari/REA; integração e publicação GitHub pelo conector.
