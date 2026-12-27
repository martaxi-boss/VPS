# Revisão cifrada de 27/12/2026

A autorização de leitura de uso único e o novo adaptador estão descritos na secção final. As notas abaixo documentam a proposta inicial anterior à autorização.

## Proposta inicial (histórico)

O diagnóstico corrente continua agregado. **Este PR não autoriza, ativa nem
executa a transferência de dados reais**; também não cria repositório, não
altera o workflow de acesso à VPS, não toca no catálogo, no manifesto, na
localização, no timer ou no mecanismo de publicação. O módulo não tem entrada
CLI. Apenas os testes sintéticos são executados na validação offline.

## Reutilização do método de 19/12

A execução 50526349607 usou CMS/AES-256-GCM e RSA-OAEP para um único
destinatário, com um artefacto cifrado por um dia. A operação de volta
50526895125 tinha importação, promoção e rollback para os seis registos de
19/12; **não executar essa operação nem reutilizar o destinatário antigo**.
O workflow atual não contém a etapa de exportação. Não levantar a restrição
do diagnóstico de leitura documentada em INCREMENTAL_REVIEW.md.

A proposta só admite o instantâneo de 27/12 confirmado pela pré-validação:
299 fichas, 1.140 aprovações ativas, exatamente 14 IDs esperados com 56 pares,
44 candidatos estruturalmente limpos e 12 que requerem revisão estrutural.
Não colocar os IDs reais no código ou nos logs. Uma nova rotação de conteúdo
ou qualquer diferença recusa o lote. Não repetir a chamada ao fornecedor.

## Antes de qualquer transferência real (etapa separada)

1. Verificar a identidade da VPS e os oito ficheiros do runtime exatamente
   como no workflow de auditoria existente. Ler apenas o catálogo, cache,
   revisão, overlay, fila e ativação no contexto já permitido; não ler
   credenciais. Verificar caminhos canónicos, ficheiros regulares, proprietários,
   modos esperados e limites; utilizar a validação de origem fresca do runtime.
2. Obter, em leitura separada e autorizada, só os SHA-256 dos seis ficheiros,
   o carimbo do catálogo e o compromisso SHA-256 da lista ordenada de IDs
   realmente pendentes. Conferir com o conjunto esperado da auditoria; o
   número 14 por si só é insuficiente. Não deduzir autorização de um novo
   instantâneo a partir do resultado da própria exportação.
3. Um revisor autorizado cria um certificado RSA novo, de 3072–4096 bits,
   válido por um dia. A chave privada fica exclusivamente em espaço privado
   autorizado do revisor; nunca vai para GitHub, logs, VPS ou chat.
   O adaptador recebe unicamente o certificado público PEM. Um registo de
   autorização independente e vinculado à revisão exata do código deve
   aprovar o destino e os compromissos dos ficheiros/IDs. O objeto de âmbito
   tem `scope`, `issued_at`, `expires_at`, `catalogue_updated_at`,
   `file_sha256`, `pending_ids_sha256` e
   `recipient_certificate_sha256`. Expira em, no máximo, uma hora.
   A função não cria, verifica a identidade nem concede autorização ao revisor:
   essa é a responsabilidade da etapa isolada e protegida, antes de a chamar.
4. Apenas na revisão protegida e após a autorização específica do novo lote,
   integrar o módulo no passo de leitura existente. Fornecer a captura
   verificada dos seis ficheiros através de uma função que os releia a cada
   chamada. O módulo confirma os hashes, as decisões existentes (limite
   1.200), o overlay e a fila reconstruídos com os validadores atuais,
   o âmbito imutável e a chave exclusiva. Volta a verificar tudo após cifrar.
   Em recusa, não deixar ficheiro parcial nem obter outro destinatário.
5. O único resultado permitido é CMS DER cifrado, nunca o texto original,
   listas de IDs, chave privada, credenciais ou um JSON legível. Qualquer
   futura utilização de artefacto da infraestrutura existente tem de ser
   expressamente autorizada para **ciphertext mesmo se o artefacto for
   acessível publicamente**. Não assumir que um artefacto do repositório
   público é privado. Se esta autorização não for dada, não carregar nada.

Exemplo **não executável** da configuração estrita de uma futura etapa já
autorizada, usando a ação fixada no método de 19/12. O adaptador deve criar
apenas o CMS num diretório temporário exclusivo, escrever atomicamente se
todo o controlo passar e apagar o ficheiro no runner em qualquer resultado.
Nenhum texto descifrado pode ser escrito no runner. Não instalar este
exemplo nem fornecer um gatilho nesta proposta.

```yaml
- uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f
  with:
    name: sevelora-private-review-sealed
    path: ${{ runner.temp }}/sevelora-private-review.cms
    retention-days: 1
    if-no-files-found: error
    overwrite: false
    include-hidden-files: false
```

A receção autorizada deve verificar a integridade, o destino e os hashes,
decifrar em memória no espaço privado do revisor e eliminar a cópia e a
chave após a revisão, sem incluir material real em relatórios públicos.
Confirmar ausência de outros destinatários e não reutilização da chave.
A aprovação linguística e a publicação são operações **separadas**: a leitura
não muda nenhuma aprovação. Qualquer futuro importador deve preservar as
1.140 aprovações válidas, manter o limite do manifesto (1.200), confirmar que
a origem/ficheiros continuam iguais e não aceitar decisão que não tenha sido
efetivamente revista. Não recriar o catálogo ou repetir traduções válidas.

## Leitura de uso único autorizada às 13:34 UTC (27/12)

A biblioteca inativa acima fica intacta. O adaptador separado desta revisão apenas pode ser acionado manualmente pelo titular, sobre a revisão exata da `main` protegida, entre 13:34:15 e 14:34:15 UTC. Rejeitar outros atores, refs, títulos, origens e destinos; não prolongar a janela ou trocar de lote. Não há `push`, PR, cron ou `sudo` na ligação à VPS. O segredo de transporte preexistente só é usado pela etapa SSH contra a chave do host já fixada; não faz parte dos dados nem do artefacto. A chave privada de revisão não se encontra aqui. Não ativar o mecanismo de publicação da aplicação.

1. Confirmar CI, commit protegido e a impressão do certificado público deste destinatário; usar primeiro `fingerprint` com `six_hashes=none` e o SHA integral do commit protegido verificado. Saída única do adaptador: seis SHA-256, nenhum texto, ID ou artefacto. Confere o catálogo/overlay previamente atestados e o compromisso dos 14 IDs. Contagem, IDs ou ficheiros divergentes recusam leitura.
2. Conferir externamente o recibo e a revisão do código; só depois acionar `seal` na MESMA revisão, fornecendo os seis hashes do recibo anterior na ordem `source,cache,review,overlay,queue,activation`. Nunca inventar os quatro hashes não publicados pela auditoria numérica anterior. Reconfirmar autorizações nativas quando requeridas. A saída só pode ser um CMS autenticado dirigido à chave exclusiva fixada; artefacto público cifrado por um dia. Nunca enviar conteúdo descifrado para GitHub. Não repetir `seal` após sucesso ou quando o resultado estiver incerto; verificar primeiro o histórico dos runs e dos artefactos.
3. Verificar no espaço privado o destinatário, hashes e as 56 combinações, registar decisões por nome e descrição e conservar exclusivamente o resultado privado necessário. O adaptador não publica nada na loja, não escreve dados nem aprova traduções. Depois da receção, retirar este adaptador temporário por PR normal, conservando validação e histórico; após as 14:34:15 UTC recusa antes de usar a credencial. Não reativar sem nova autorização para o estado e período concretos.

## Operação de leitura encerrada

A leitura autorizada foi concluída e o adaptador temporário retirado. Recibos do GitHub Actions: pré-validação `52117277582` e exportação cifrada `52117390988`. O único artefacto produzido na exportação contém apenas o envelope cifrado, com retenção de um dia. Foram verificados, em privado, o destino e os 56 pares esperados. As decisões e os textos ficam fora deste repositório. Esta operação não importou, não ativou nem publicou conteúdos e não alterou a loja. Não reativar este acesso para outro lote.
