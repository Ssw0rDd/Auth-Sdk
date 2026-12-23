# ADR 0021 — Uma chave raiz, e as outras derivadas dela

- Status: aceito para a linha 0.11
- Data: 2026-12-21

## Contexto

Até a 0.10 um servidor completo pedia seis chaves aleatórias, uma por
finalidade: cofre, registros do navegador, índice dos registros, rede, nomes no
Redis e códigos por e-mail. Isso trazia três problemas.

1. **Instalação.** Seis segredos para gerar, guardar, montar e não trocar de
   lugar. Usar o mesmo valor em dois lugares funcionava, e desfazia a separação.
2. **Rotação.** Só o cofre e os registros tinham chave aposentada, cada um com
   seu par de variáveis. As outras não tinham caminho.
3. **O que vem depois.** Senha selada, etiquetas de integridade e cookie de
   dispositivo precisam de chaves próprias. Cada uma seria mais uma variável
   obrigatória para quem já está em produção.

## Decisão

1. **Uma raiz de 256 bits por geração.** A raiz nunca cifra nada. Cada
   finalidade recebe uma subchave de
   `HKDF-SHA256(salt = "sdk-auth/root/v1", IKM = raiz, info = "sdk-auth/v1/" ‖ rótulo, L = 32)`,
   derivada no início do processo. O registro de rótulos é fechado, e um rótulo
   nunca muda de sentido.
2. **O id diz a geração.** O que é selado pela geração `N` leva o id `root:N`.
   O `:` está fora do alfabeto dos ids antigos, então não há colisão com uma
   chave que já existe.
3. **Três estados.** Uma geração está ativa (sela e deriva as chaves de busca),
   em standby (só abre) ou aposentada (só abre). Só uma é a ativa.
4. **Duas fontes, nunca juntas.** `SDK_AUTH_ROOT_KEY_B64` com a geração e o
   estado, para uma raiz só; ou `SDK_AUTH_KEYRING`, um documento JSON com várias
   gerações, para rotacionar.
5. **As chaves antigas continuam valendo.** As do cofre e dos registros passam
   a só abrir. As que acham dados por valor (índice, rede, Redis e códigos por
   e-mail) vencem a derivada enquanto estiverem definidas: trocá-las sem aviso
   derrubaria sessões e zeraria contadores.
6. **Standby antes de ativar.** Uma instância sem a raiz não abre `root:N`, e o
   servidor Rust apaga o registro de navegador que não consegue abrir. Por isso
   a raiz vai primeiro, em standby, para todas as instâncias.
7. **Recusar no início, com mensagem fixa.** Raiz de zeros, raiz de teste
   publicada, raiz igual a uma chave de finalidade, geração fora da faixa,
   campo desconhecido no documento e arquivo legível por outros usuários (Unix)
   impedem o início. A mensagem cita a variável, nunca o valor nem o caminho.
   Em standby, a falta de uma chave antiga não sugere ativar a raiz: isso
   deixaria para trás o que a chave perdida selou.
8. **O segredo do webhook fica de fora.** Ele é dividido com o receptor, e não
   pode sair da raiz do servidor.
9. **O `keygen` gera a raiz.** `keygen --legacy` mantém uma chave por
   finalidade.

10. **Senha selada, opcional.** O hash de senha pode ser cifrado com a subchave
    `password-seal` e guardado na mesma coluna, como
    `sdk-seal/1:root:N:<nonce>:<texto cifrado>`. O realm e a conta entram nos
    dados autenticados, e por isso o valor só abre na linha dela. O selo fica por
    fora do Argon2: trocar a chave não exige a senha nem um hash novo. A
    transição (`accept-legacy`) tem data de fim de até 90 dias, para que ela não
    vire o estado permanente. Uma geração que ainda tem senha sob ela não pode
    faltar no início.

O TypeScript deriva as chaves do BFF com o mesmo HKDF, conferido pelos mesmos
vetores (`crates/sdk-auth-crypto/tests`). O documento do keyring só é lido pelo
Rust: o `@sdk-auth/node` entrega ao BFF as gerações já conferidas, e não existe
um segundo parser para divergir.

## Alternativas descartadas

- **Continuar com uma chave por finalidade.** Mantém a separação, e cobra de
  cada instalação o preço de cada finalidade nova.
- **Usar a raiz direto, com contextos diferentes.** Uma falha numa construção
  exporia todas. Com subchaves, o que vaza de uma finalidade não alcança as
  outras.
- **Trocar as chaves de busca junto com a raiz, sem sobreposição.** Mais
  simples, e derruba todas as sessões na adoção.
- **Geração automática no primeiro início.** Duas réplicas criariam raízes
  diferentes, e um volume perdido viraria uma chave nova em silêncio.

## Consequências

- Uma instalação nova guarda **uma** chave. Quem tem a raiz tem todas as
  outras: ela pede o mesmo cuidado que as seis juntas, e uma cópia fora do
  banco.
- Uma raiz perdida não tem volta: os segundos fatores não abrem e os
  navegadores entram de novo.
- O banco guarda um valor de conferência de cada geração que já esteve ativa
  (`crypto_key_checks`), e outra chave com o mesmo número impede o início. Uma
  geração em standby é conferida e nunca gravada, para que uma errada não tome o
  número. O log mostra um prefixo desse valor (`kcv`), para comparar instâncias.
- Voltar para uma versão sem a raiz pede uma ordem própria, descrita em
  [MIGRATION-0.11](../MIGRATION-0.11.md#uma-chave-raiz).
- Uma raiz embrulhada por um KMS tem os campos `kek` e `wrapped` reservados no
  documento. Hoje são recusados, nunca ignorados.
