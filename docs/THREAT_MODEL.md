# Modelo de ameaças

## Atualização 2026-12-08 — plano v3, Fase 1.2 (senha e MFA no servidor Rust)

- **Mesmas regras nos dois lados.** A conformidade agora cobre, nos dois
  alvos e com TOTP calculado de verdade:
  - cadastrar o TOTP;
  - confirmar com código errado e com id malformado;
  - o login pedindo o segundo fator, e o dispositivo confiável pulando-o e
    rotacionando a concessão;
  - códigos de recuperação de uso único, invalidados ao gerar outros;
  - esquecer o dispositivo confiável;
  - trocar a senha, recusando sem o segundo fator;
  - desligar o MFA.
- **Prova forte.** Trocar a senha com MFA ligado, gerar códigos novos,
  substituir o TOTP e desligar o MFA exigem a senha atual e um segundo
  fator, conferidos pelo core. A prova de `/password/set` aceita só os
  quatro tipos conhecidos; campos a mais recusam o pedido.
- **Sessão depois de trocar credenciais.** Trocar a senha ou desligar o MFA
  encerra a sessão deste navegador, junto com o desafio de segundo fator e o
  fluxo pendentes.
- **Dispositivo confiável esquecido.** Revogar o dispositivo deste navegador
  apaga o registro local e o cookie na mesma resposta. Um id de outra conta
  responde `404`, igual a um id inexistente.
- **Segredos na memória.** O corpo JSON das rotas é apagado ao sair de escopo,
  agora também nos objetos aninhados (a prova de `/password/set` leva a
  senha). O segredo TOTP e os códigos de recuperação saem uma única vez, com
  `Cache-Control: no-store`.
- **Erro que confunde o usuário.** Senha nova fora da política responde
  `400` nos dois lados. Antes, no TS, respondia `401`, como se a senha
  atual estivesse errada.

## Atualização 2026-12-07 — plano v3, Fase 1.2 (conformidade, sessões e imagem)

- **Duas implementações que divergem.** O BFF TS e o servidor Rust passam
  pela mesma suíte caixa-preta (`security/conformance`), por HTTP cru:
  - pedidos forjados (`Origin`, `Sec-Fetch-Site`, CSRF e cookies ausentes
    ou repetidos);
  - corpos inválidos;
  - credenciais erradas e enumeração de contas;
  - links de uso único;
  - sessões da conta.

  Um desvio de segurança num dos lados falha a suíte.
- **Capacidade que não corresponde à rota.** A suíte confere nos dois sentidos:
  toda capacidade anunciada responde, e toda desligada responde `404`. No
  TS, ela achou rotas de passkey servidas com a capacidade desligada:
  listar, renomear, revogar e registrar passkey na conta sem backend de login
  por passkey (uma credencial que não serviria para entrar). Achou também o
  login por passkey checando o CSRF antes da capacidade. Os dois foram
  corrigidos.
- **Revogar sessão alheia.** O core só revoga sessões do dono do token. O id
  de uma sessão de outra conta responde `404`, igual a um id inexistente, então
  a rota não serve para descobrir ids.
- **Sessão revogada que continua no navegador.** Revogar a sessão atual, ou
  todas, apaga o registro local e o cookie na mesma resposta. O `/logout/all`
  também descarta o desafio de segundo fator e o fluxo pendentes.
- **Refresh concorrente.** As rotas de conta leem a sessão sob o lease dela.
  Oito leituras concorrentes no meio da janela de refresh passam sem revogar
  a sessão por reúso do refresh token.
- **Cursor que derruba o login.** Um cursor de sessão que acabou responde
  `400`, nunca `401`, que levaria o navegador a sair.
- **Contêiner.**
  - Roda com usuário sem privilégio, sobre distroless (sem shell nem gerenciador
    de pacotes), e funciona com raiz somente leitura.
  - O compose de exemplo tira todas as capabilities e liga `no-new-privileges`.
  - O admin vem desligado, e as chaves ficam num volume montado somente leitura.
  - Imagens base fixadas por digest.
- **Banco e Redis no exemplo de compose.** Só escutam no loopback do pod e não
  são alcançáveis de outros contêineres. As flags de texto puro continuam
  valendo só para loopback.
- **Riscos residuais.**
  - **Compose de exemplo:** a senha do PostgreSQL fica no ambiente, visível a
    quem controla o daemon do Docker, que já equivale a root no host.
  - **Fora do pod:** produção deve usar TLS (`VerifyFull` no PostgreSQL,
    `rediss://` no Redis).

## Atualização 2026-12-07 — plano v3, Fase 1.2 (`sdk-auth-server`)

- **Admin exposto.** O listener de administração só aceita endereço de
  loopback. Qualquer outro é recusado na partida, e `off` desliga o listener.
  Até a Fase 1.3 ele não serve nada.
- **Endereço forjado no `X-Forwarded-For`.** O servidor só usa a entrada que o
  proxy mais externo acrescentou: a n-ésima a partir da direita, com
  `SDK_AUTH_TRUSTED_PROXY_HOPS=n`. As entradas à esquerda, digitadas pelo
  cliente, nunca contam. Cabeçalho ausente, curto, longo demais (mais de 64
  entradas) ou inválido gera nenhum fingerprint, e o lock cobre a conta
  inteira. Sem `SDK_AUTH_NETWORK_HASH_KEY_B64`, configurar hops é erro: ficaria
  em silêncio sem efeito.
- **Rotação de IPv6.** O fingerprint usa a rede `/64`, que um assinante
  normalmente controla inteira. Trocar de endereço dentro dela não escapa do
  lock.
- **SSRF pelo webhook de entrega.**
  - A URL precisa ser `https`, sem credenciais. O host é resolvido a cada
    envio, e qualquer endereço interno (privado, loopback, link-local, CGNAT,
    metadados de nuvem, NAT64/6to4 em volta deles) é recusado.
  - A conexão fica presa ao IP checado (sem DNS rebinding), e redirect e proxy
    do ambiente são ignorados.
  - O token do link vai no corpo. O receptor deve validar a assinatura antes
    de confiar no corpo e nunca registrar o token em log. O buffer do corpo é
    zerado depois do envio; a cópia interna do cliente HTTP não é.
- **Prontidão como amplificador.** O `/readyz` é público, mas faz no máximo
  uma passada de sondas por segundo, sob lock, com limite de 2 s. Mil
  chamadas viram uma ida ao banco.
- **Vazamento em log.** O log de acesso tem método, rota (template), status e
  duração. Nunca tem query, cabeçalho, cookie, endereço ou corpo, e rota
  desconhecida aparece como `unmatched`. Erros de configuração citam a
  variável, nunca o valor. O smoke conferiu que nenhuma chave gerada aparece
  nos logs.
- **Chaves geradas.** O `keygen`:
  - nunca imprime chave;
  - cria cada arquivo com `create_new`, então arquivo ou link existente
    falha;
  - recusa tudo se um arquivo já existe;
  - apaga o que escreveu se falhar no meio;
  - no Unix, usa os modos `0700`/`0600`.
- **Dependência fora do ar.** Com Redis configurado e inacessível, o servidor
  não sobe e o `/readyz` responde `503`. Nunca cai para estado local, o que
  dividiria sessões entre réplicas.
- **Riscos residuais.**
  - **TLS e limites de borda:** o servidor não termina TLS nem limita conexões
    por IP. Isso é do proxy na frente.
  - **Windows:** os arquivos de chave herdam a ACL do diretório.
  - **Link de entrega:** se as três tentativas falharem, ele se perde. Não há
    fila persistente, e o usuário pede de novo.
  - **Várias réplicas:** sem Redis, cada réplica tem o próprio estado de
    navegador. O servidor avisa no log, mas não impede.

## Atualização 2026-12-07 — plano v3, Fase 1.2 (`sdk-auth-axum`)

- **Token no navegador.** As rotas Rust seguem o BFF TS: o navegador só recebe
  um identificador aleatório de 256 bits em cookie `__Host-`/`HttpOnly`. Os
  tokens ficam no store, cifrados com XChaCha20-Poly1305. A AAD é a chave de
  armazenamento, então um valor copiado para outra chave não abre.
- **Quem lê o store.** As chaves de armazenamento são fingerprints BLAKE3 com
  chave própria do cookie. Quem lê o Redis não obtém cookie nem token.
- **Corrida de refresh entre abas e réplicas.** A rotação do refresh token
  roda sob lease por sessão; sem ele, duas leituras reapresentariam o mesmo
  token e o core revogaria a sessão como roubada. O lease do Redis guarda um
  token aleatório, é renovado enquanto o dono trabalha e só é liberado por
  compare-and-delete, então um dono lento nunca libera o lease de outro.
- **Falha do store.** Qualquer erro do Redis vira `503`. Uma leitura que
  falhou nunca é tratada como "sem sessão", e uma queda curta não desloga
  ninguém. Um registro que nenhuma chave abre (rotacionada ou adulterada) é
  apagado e o cookie sai, para o navegador não ficar preso.
- **Enumeração de contas.** Cadastro, reenvio de verificação e pedido de reset
  respondem igual, com o mesmo tempo mínimo. A entrega roda em segundo plano
  e só registra o tipo da mensagem em caso de erro, nunca o endereço.
- **Cookie tossing e cabeçalhos repetidos.** Cookie ou cabeçalho (`Origin`,
  `X-CSRF-Token`, `Authorization`) enviado duas vezes conta como ausente.
- **Riscos residuais.**
  - `MemoryBlobStore` vale para um processo só; várias réplicas precisam do
    Redis.
  - Os guards de verificação humana e de senha vazada ainda não existem no
    Rust.
  - Um logout com o access token já expirado não revoga a sessão no core. O
    refresh token, porém, é apagado do store junto com o registro, e ninguém
    mais consegue usá-lo.

## Atualização 2026-12-07 — plano v3, Fase 1.1

- **Esgotamento de memória pelo Argon2.** Cada hash usa ~19 MiB. Antes, cada
  login concorrente virava uma thread de bloqueio, sem teto: mil logins
  simultâneos pediriam ~19 GB. Agora o `TokioBlockingExecutor` limita os
  hashes simultâneos a uma vaga por CPU; o excedente espera na fila sem segurar
  thread nem memória. A vaga só é devolvida quando o hash termina, então
  cancelar a requisição não burla o limite.
- **Digests sem chave (SDK-019), reavaliado.** Tokens e API keys têm 256 bits
  aleatórios, então quem só lê o banco não consegue invertê-los. Uma chave nos
  digests protegeria contra quem consegue *escrever* no banco e insere um
  digest calculado por ele. Mas esse mesmo atacante já toma qualquer conta
  trocando o `password_hash` por um Argon2 calculado offline. Uma chave só nos
  digests não fecha essa porta. A defesa real é o par "pepper de senha (HMAC
  com chave fora do banco antes do Argon2) + digests com chave", com rotação.
  Fica registrado como item próprio, com ADR, e não como migração isolada.
- **Precisão do throttling no Redis.** O Redis guarda milissegundos; um
  bloqueio pode terminar até 1 ms antes. Sem efeito prático no limite de
  tentativas.

## Atualização 2026-12 — Fase D do plano v2 (eventos, webhooks e guards)

- **SSRF pelo webhook.**
  - O endpoint precisa ser `https`, sem credenciais nem fragmento.
  - Antes de cada passada, o dispatcher resolve o host e recusa:
    - loopback, faixas privadas, link-local, CGNAT e multicast;
    - ULA e documentação;
    - IPv4 mapeado em IPv6, NAT64, 6to4 e Teredo.
  - O IP aprovado fica fixado na conexão, o que fecha o DNS rebinding.
  - O cliente não usa proxy do ambiente e não segue redirect: um 3xx conta
    como falha.
  - Um teste usa um receptor que redireciona para outro endereço local e
    confere que nada chega a ele.
- **Webhook forjado ou repetido.**
  - A assinatura HMAC-SHA256 cobre id, timestamp e corpo.
  - A verificação compara em tempo constante e recusa timestamp fora de 5
    minutos.
  - O receptor deduplica pelo `webhook-id`, porque a entrega é
    *at-least-once*.
  - O segredo anterior continua valendo durante a rotação.
- **Vazamento pelo payload.**
  - O evento leva o `metadata` da auditoria, que nunca contém token, senha,
    digest nem segredo TOTP.
  - O `LoginSucceeded` e o `NewDeviceSignIn` levam user agent e
    `network_hash`, que é um HMAC do endereço e não o IP. Quem recebe o
    webhook passa a guardar esses dados pseudônimos.
- **Receptor fora do ar.** Uma falha não bloqueia o fluxo de autenticação: o
  evento fica no outbox e volta depois. Depois do limite de tentativas, ele vai
  para o hook de dead-letter, em vez de crescer sem fim.
- **Robôs no cadastro e no login.**
  - O desafio humano é ligado depois que a rede leva 429, ou sempre.
  - O token é conferido no servidor contra o hostname do BFF e, no Turnstile,
    contra a ação.
  - Se o provedor cai, a resposta é 503 (`fail_closed`), a menos que o host
    escolha `fail_open`.
  - O BFF não manda ao provedor nenhum dado da conta.
- **Senha vazada.** Só os 5 primeiros caracteres hex do SHA-1 saem do servidor,
  com padding na resposta. Se a fonte cai, o padrão deixa passar, porque a
  política de senha do core continua valendo. O host pode escolher recusar.
- **Aviso de novo dispositivo.** `NewDeviceSignIn` permite avisar o usuário. O
  sinal é fraco por natureza: user agent e rede mudam sem ataque, e um atacante
  pode copiá-los. Use o evento como aviso, nunca como bloqueio.

## Atualização 2026-12 — Fase C do plano v2 (ciclo de vida da conta)

- **Conta desabilitada que ainda entra.** Desabilitar revoga sessões e
  dispositivos confiáveis e fecha todos os desafios pendentes na mesma
  transação. Os três stores recusam criar sessão, aceitar access token e
  rotacionar refresh de conta desabilitada; isso cobre logins em voo (OAuth,
  OTP, MFA, passkey). No PostgreSQL, uma sessão criada em corrida com a
  desabilitação fica inútil, porque toda leitura de token checa `disabled_at`.
- **Recadastro durante a carência.** A conta continua existindo até a exclusão
  definitiva, então o e-mail e as identidades federadas continuam presos a ela.
- **Restauração indevida.** O link de restauração só vale enquanto há exclusão
  agendada; ele nunca levanta um bloqueio de administrador. Bloquear depois do
  pedido também consome o link.
- **Dados pessoais após a exclusão.** A exclusão definitiva apaga a conta em
  cascata, apaga papéis IAM e desafios de OTP, e limpa metadados de auditoria e
  payload do outbox da conta.
- **Sequestro por troca de e-mail.** A troca exige prova fresca (senha, sessão
  MFA ou passkey recente, ou login recente em conta sem senha) e confirmação no
  endereço novo. A confirmação revoga todas as sessões e todos os desafios de
  reset e verificação. O endereço antigo recebe um link de desfazer por 7 dias;
  desfazer também revoga os dispositivos confiáveis. Se o endereço novo já
  existe, o pedido não envia nada, e a resposta é igual. Trocar ou redefinir a
  senha fecha a confirmação pendente, e um pedido cuja sessão acabou no caminho
  não grava nada: quem tinha a senha antiga não leva a conta depois.
- **Conta criada com o e-mail de outra pessoa.** O primeiro login por código num
  endereço nunca verificado apaga a senha e encerra sessões, dispositivos,
  passkeys e desafios de antes: quem cadastrou o endereço alheio não fica com
  acesso. Já o link de verificação do cadastro mantém a senha, porque confirma
  aquele cadastro. Quem não se cadastrou não deve abri-lo. **Limite:** com
  `require_verified_email` desligado, quem cadastrou o endereço alheio pode
  também ligar um TOTP. O login por código é recusado para conta com TOTP, e
  redefinir a senha não tira o segundo fator. O endereço continua não
  verificado, e o dono da caixa não entra. A biblioteca não tem operação que tire
  o TOTP de outra pessoa: o operador pode só bloquear a conta
  (`disable_account`). Outro limite da mesma configuração: se esse cadastro
  trocou o e-mail para outro endereço, o link de desfazer vai para a caixa alheia.
  Quem o abre recebe a conta de volta já verificada e ainda com a senha de quem a
  criou, e o login por código não limpa mais nada. Sem TOTP, o dono deve, nesta
  ordem: redefinir a senha, entrar, revogar as passkeys, desvincular os logins
  sociais que não reconhece e encerrar as outras sessões. Com um TOTP de quem
  criou a conta, vale o limite anterior.
- **Token velho de reset ou verificação.** Mudar o e-mail consome os desafios
  pendentes. Um link enviado ao endereço antigo deixa de valer.
- **Senha em conta só social.** Definir senha exige login recente e falha se a
  conta já tiver senha, sem sobrescrever.
- **Exportação como vazamento.** Exportar exige prova fresca. O JSON é montado
  campo a campo: não leva hash de senha, semente TOTP, códigos de recuperação,
  chave pública de passkey, digest de token nem `network_hash`. A auditoria vai
  sem `metadata`. O BFF responde com `no-store`.
- **Session fixation.** O BFF nunca adota um id de sessão vindo do navegador:
  cada login, conclusão de MFA e login federado grava um id novo e aposenta o
  anterior. Um teste planta um cookie antes do login e confere isso.

## Atualização 2026-12 — Fase B do plano v2 (sessões e hot paths)

- **Deadlock entre refresh e revogação.** O refresh travava o token antes da
  sessão; reset, "sair de todos" e a exclusão em cascata travam na ordem
  inversa. Agora todos seguem a ADR 0019 (usuário, sessão, tokens). O contrato
  de refresh paralelo e a corrida refresh × reset × "sair de todos" rodam
  contra o PostgreSQL real.
- **Sessão esquecida aberta.** `session_idle_timeout` (desligado por padrão)
  encerra a sessão sem uso; access e refresh são recusados.
- **Refresh perdido na rede.** Sem janela, repetir o refresh revoga a sessão
  (detecção de reuso). Com `refresh_reuse_grace` (até 60 s), a repetição só vale
  se o token emitido no lugar nunca foi usado, e esse token é aposentado. Se
  ele aparecer depois, conta como reuso e revoga a sessão. Limitação: o access
  token emitido junto com o token aposentado vale até expirar (10 min por
  padrão).
- **Revogação em voo.** `validate_access` não trava a sessão. Uma requisição
  que começou antes de uma revogação confirmada ainda pode passar; a próxima
  já é recusada.
- **Conta desabilitada.** O esquema v14 traz `users.disabled_at`. A leitura do
  access token e o refresh já recusam usuário desabilitado. A Fase C liga o
  bloqueio.
- **Oráculo entre realms.** O id de credencial de passkey era único no banco
  inteiro; um realm descobria que um id existia em outro. Agora é único por
  realm.
- **Crescimento sem fim.** `purge_expired` apaga em lotes, com `SKIP LOCKED`,
  sessões encerradas, tokens e desafios vencidos e contadores ociosos. Ele
  recusa retenção menor que a maior janela de tentativa mais o bloqueio.
  Auditoria e outbox não são apagados.
- **Fila no BFF.** Com `needsRefresh`, a leitura de sessão não pega lease nem
  grava. A rotação continua sob lease, então dois requests nunca rotacionam o
  mesmo refresh token.

## Atualização 2026-12 — onda 1 de endurecimento

- **Bloqueio de conta por terceiros.** O bloqueio duro de senha passa a ser por
  (conta, rede) e por rede. Por conta, só um teto alto com atraso progressivo.
  Quem só conhece o e-mail não tranca mais o dono que entra de outra rede.
  Token de dispositivo confiável válido ignora a chave por conta. Limitação: sem
  `network_hash` informado pelo host, a chave (conta, rede) degrada para uma
  chave por conta.
- **TOTP por força bruta.** As falhas de segundo fator contam por conta entre
  desafios (10 por hora). Antes, cada login com a senha certa abria 5 tentativas
  novas.
- **Abuso de entrega.** Pedido de verificação e de reset tem limite por endereço,
  registrado antes da busca da conta: a resposta não revela existência.
- **Enumeração por tempo no BFF.** A entrega roda em segundo plano, e as
  respostas genéricas têm piso de tempo configurável.
- **Vazamento de cookie por listagem do KV.** As chaves do BFF no Redis são
  HMAC do ID; o digest do código de reset é HMAC com chave.
- **Deadlock em vínculo federado.** `begin` e `complete` travam o usuário antes
  do desafio.
- **Cadeia de suprimentos.** `deny.toml` é a única lista de exceções; CI usa
  `--locked`, ferramentas com versão fixa e imagens por digest; fuzz semanal
  cobre os quatro alvos.
- **Criação de contas em massa.** Contas novas por rede têm limite
  (`signup_network_attempts`), no cadastro por senha e no primeiro login
  federado. O e-mail de vínculo federado gasta o orçamento de entrega do
  endereço. Limitação: sem `network_hash`, o limite por rede não se aplica.
- **Testes que passavam sem rodar.** Os contratos de PostgreSQL e Redis falham
  no CI se o serviço faltar (`SDK_AUTH_REQUIRE_SERVICES=1`). Contratos novos
  provam que N tentativas paralelas nunca passam do limite e que refresh, reset
  e "sair de todos" em corrida não deixam sessão anterior ao reset viva. Um
  teste de modelo compara memory, SQLite e PostgreSQL em sequências aleatórias.

## Atualização 0.8 (2026-10-17)

- Unlink de identidade externa exige a mesma prova fresca do link e nunca
  remove o último meio de acesso (senha, passkey ativa ou outra identidade
  ativa). OTP de e-mail não conta como meio restante. A linha revogada
  permanece sob a chave única e só a mesma conta a reativa, com prova.
- E-mail do provider tem grau tipado (`Hint`, `ProviderVerified`,
  `Authoritative`). Só `Authoritative` cadastra ou seleciona candidato a link;
  endereço mutável ou externo ao provider nunca identifica ninguém. Origem e
  instante da evidência ainda não são persistidos.
- Um único `IdentityResolver` decide federação e OTP a partir de fatos
  (dono do subject, grau do e-mail, dono do e-mail) e política; stores só
  informam o que existe.
- Piso `session_issued_after`, guardado fora do banco, recusa sessão criada
  antes do instante configurado em `validate_access` e `refresh`. Isso fecha a
  janela em que um dump restaurado reativa sessão revogada; sem o piso, a
  janela continua aberta.
- Listagem de identidades devolve apenas id, provider, issuer, subject, e-mail
  verificado no link e datas; nenhum bearer ou prova.

## Atualização 0.7

- Identidade externa usa issuer HTTPS exato mais subject estável; e-mail,
  username, UPN e `preferred_username` nunca autenticam nem são chave durável.
- E-mail verificado igual exige link explícito com sessão e prova fresca; não há
  auto-link. Primeiro login sem conta grava usuário sem senha, identidade,
  sessão, audit e outbox atomicamente.
- Constraints de e-mail e issuer/subject mais retry tipado impedem duplicação em
  corridas. Login local de conta sem senha usa fake verification.
- Sessão de provedor permanece AAL1 até existir profile de assurance explícito;
  claims do provedor não promovem MFA ou phishing resistance implicitamente.
- O caminho padrão isola WebAuthn/OpenSSL dos crates portáveis e possui gate
  zero-setup em Windows, Linux e macOS.
- O pacote Node público exigirá prebuilds assinados, checksums e proveniência;
  distribuição a partir de build local não verificado não faz parte do contrato.
- Respostas HTTP de recuperação/verificação pertencem ao BFF e devem ser
  indistinguíveis para contas existentes e inexistentes. O dispatch opcional
  nunca pode atravessar a fronteira confiável do host.
- Browser não recebe access/refresh, PKCE verifier, nonce pendente, link token,
  challenge MFA ou ceremony token. Cookies carregam apenas IDs aleatórios.
- Stores BFF distribuídos selam estado com AES-256-GCM e AAD contextual; replay
  de ciphertext sob outro tipo/ID falha autenticação.
- Refresh rotation da sessão backend é persistida durante a inspeção; token
  predecessor não permanece como única cópia após uma resposta bem-sucedida.
- Inspeções concorrentes são serializadas por sessão em todas as réplicas;
  múltiplos refreshes simultâneos não podem acionar revogação falsa por replay.
- Código browser é assumido público. Ausência de source maps e minificação
  reduzem exposição acidental, sem substituir controles server-side.

## Atualização 0.6

- PostgreSQL usa TLS `verify-full`, pool limitado, timeouts e transações para
  todas as mudanças que combinam estado, audit e outbox.
- Rate limit é sliding-window exato; conta e rede são buckets independentes.
- Redis oculta subjects com BLAKE3 keyed e falha fechado sem fallback local.
- Outbox usa claims opacos, lease expirável e ack vinculado ao claim.
- IAM serializa mutações por realm para preservar último owner e limites sob corrida.
- Migração offline bloqueia escritores SQLite e startup PostgreSQL até `complete`.

- WebAuthn exige UV, RP ID imutável, origens exatas e estado exclusivamente
  server-side, expirável e single-use.
- Credential ID é único; registro é ligado à sessão e ao usuário que o iniciou.
- Counter positivo não monotônico revoga a passkey e bloqueia criação de sessão.
- Email não é autenticador: não existe magic-link login nem bypass de step-up.
- Password reset preserva passkeys e MFA, mas revoga sessões e trusted devices.
- Estado e credencial do provider persistem `provider_id` e versão e falham
  fechados quando incompatíveis.

- Journaled mutations gravam estado, audit append-only e, quando aplicável,
  outbox na mesma unidade atômica; falha de qualquer escrita causa rollback.
- Audit e outbox são tabelas e APIs distintas para impedir que acknowledgement
  de entrega apague evidência operacional.
- Ciphertexts registram versão, algoritmo e key ID; valores desconhecidos falham
  fechados.
- O provider software não declara FIPS. Um provider validado dependerá do módulo
  e ambiente de execução específicos.
- Assurance é conservador: trusted-device não eleva AAL; TOTP e recovery code não
  são classificados como phishing-resistant.
- BLAKE3 continua como digest legado de tokens em 0.4. A migração para HMAC será
  dual-read para não revogar credenciais silenciosamente.

## Ativos

Senhas, seeds TOTP, recovery codes, passkeys, estado WebAuthn, chaves do vault, bearer tokens, API keys,
sessões, estado OAuth/BFF, papéis, permissões, service accounts, eventos e
isolamento entre realms.

## Adversários considerados

- cliente controlando todos os campos de entrada;
- atacante com senha, token ou banco roubado;
- credential stuffing, enumeração e brute force de MFA;
- replay de refresh, challenge, TOTP, recovery code ou trusted token;
- replay de cerimônia WebAuthn, origin/RP mismatch e authenticator clone;
- concorrência intencional em tokens de uso único;
- tentativa de acesso cross-realm/IDOR;
- privilege escalation por role, scope excessivo ou mutação IAM concorrente;
- replay de API key durante rotação e uso de principal desabilitado;
- leitor do banco sem a chave externa do vault;
- dependência, CI ou binding comprometido.
- indisponibilidade/manipulação de Redis para liberar brute force;
- dispatcher concorrente, crashado ou malicioso tentando ack de claim alheio;
- pool exhaustion, lock contention, schema drift e migração parcial;

## Controles

- Argon2id e verificação falsa para reduzir enumeração por timing;
- tokens aleatórios de 256 bits persistidos somente como BLAKE3 digest;
- TOTP RFC 6238 com janela ±1 e maior counter aceito persistido;
- recovery codes de 80 bits, digest e consumo único;
- XChaCha20-Poly1305 com nonce aleatório, key ID e AAD contextual;
- trusted tokens rotativos, validade absoluta e revogação em replay;
- nenhuma sessão antes da prova MFA;
- email não substitui MFA;
- passkeys com user verification obrigatória e verifier-name binding;
- ceremony state armazenado somente no servidor, com handle de 256 bits, TTL,
  limite de tentativas e consumo atômico;
- allow-list exata de origens HTTPS e identidades Android por signing certificate;
- credential IDs globais únicos, blobs limitados e provider formats versionados;
- signature counter positivo monotônico; anomalia revoga a credencial e gera audit;
- reset de senha preserva fator, revoga sessões e trusted devices;
- senha mais segundo fator para substituir/desativar MFA ou regenerar códigos;
- rate limit sliding exato para login: bloqueio duro por (conta, rede) e por
  rede, atraso progressivo por conta, segundo fator limitado entre desafios e
  entrega limitada por endereço; sucesso libera só a própria tentativa;
- Lua Redis atômico, chaves keyed-BLAKE3 e falha fechada;
- operações de consumo e criação dentro da mesma transação;
- SQL parametrizado, foreign keys e isolamento obrigatório por realm;
- eventos sem segredo em outbox transacional;
- RBAC exato e deny-by-default, sem wildcard ou herança implícita;
- catálogo isolado por realm e limites de cardinalidade contra abuso de memória;
- API keys aleatórias de 256 bits, digest BLAKE3, expiração máxima de 365 dias,
  scopes obrigatórios e grace period de rotação limitado a 24 horas;
- roles, scopes e status do principal reavaliados em toda autorização; a chave
  de uma conta bloqueada ou com exclusão agendada não autoriza;
- somente usuário com email verificado, sessão, senha e MFA frescos opera IAM;
- permissão administrativa revalidada dentro da transação da mutação;
- proteção atômica do bootstrap e do último owner humano;
- outbox `FOR UPDATE SKIP LOCKED`, lease limitado e acknowledgement claim-bound;
- schema checksummed, conjunto de tabelas validado e import status fail-closed;
- `unsafe` proibido no código próprio, exceto código gerado pela fronteira N-API;
  WebAuthn/OpenSSL são dependências externas isoladas e auditadas por supply-chain gates.

## Compromisso do banco

Um dump expõe metadados IAM, public keys passkey, ceremony state ainda válido,
ciphertext TOTP e digests. Não expõe private keys do authenticator, seeds, recovery
codes, bearer tokens ou API keys em texto. Se banco e key material forem comprometidos,
confidencialidade do TOTP é perdida; o host deve rotacionar chaves, fatores e
sessões conforme seu plano de incidente.

## Limitações

- TOTP é resistente a replay, não a phishing em tempo real. Passkeys/WebAuthn
  são o autenticador phishing-resistant preferido.
- SHA-1 é usado somente dentro de HMAC-TOTP por interoperabilidade; não é usado
  como hash geral ou assinatura.
- Trusted device não elimina verificação de senha.
- PostgreSQL ou Redis distribuem throttling entre réplicas, mas não substituem
  rate limit global/WAF contra DoS volumétrico.
- JavaScript não oferece zeroização confiável de strings e buffers.
- Memory adapter não é durável nem multiprocesso.
- RBAC 0.3 não modela atributos, relações, contexto ou ownership. O host deve
  fazer a checagem de objeto/tenant depois do grant genérico.
- API keys são bearer credentials e não são phishing-resistant; use validade
  curta, escopo mínimo, TLS, rotação e secret manager.
- Login passkey 0.5 é username-first. A etapa de descoberta pode expor diferenças
  entre conta inexistente, conta sem passkey e conta com passkey; rate limit do
  host e mensagens genéricas continuam obrigatórios. Usernameless/conditional UI
  foi adiado por maturidade da API upstream.
- Attestation é `none`; a SDK não afirma AAL3, hardware-bound ou enterprise provenance.
- OpenSSL aumenta superfície nativa e exige patching operacional rápido.
- Redis Cluster/Sentinel, leitura em réplica e active-active multi-region estão
  fora da 0.6. Redis é um acelerador de segurança, não source of truth de IAM.
- Outbox é at-least-once; consumidores não idempotentes podem repetir efeitos.

## Responsabilidade do host

TLS, cookies, CSRF, CORS, CSP, proxy confiável, WAF, rate limit global, secret
manager/HSM, rotação operacional de chaves, SMTP, backup, retenção, SIEM,
autorização HTTP/por recurso e resposta a incidentes ficam fora da biblioteca.

Restore de um dump anterior reativa sessão revogada depois desse dump quando
o processo não tem piso fora do banco. `AuthConfig::session_issued_after`, e
`sessionIssuedAfter` na fachada Node, ficam na configuração do processo. Sessão
criada antes desse instante é recusada em `validate_access` e no refresh, mesmo
com `revoked_at` vazio. Sem esse piso, o restore continua voltando ao estado
antigo. O piso não substitui revogação explícita nem cobre queda depois de um
commit já confirmado.
