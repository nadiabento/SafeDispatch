# SafeDispatch — Mensageiro Seguro

Sistema de mensagens com **cifra ponta a ponta**, feito em Java (apenas a biblioteca standard, sem TLS e sem serialização Java) para a disciplina de **Segurança Informática**.

Nadia Bento e Jessica Pereira

| Módulo | Tema                                 | Onde está                                                                 |
| ------ | ------------------------------------ | ------------------------------------------------------------------------- |
| A      | Proteção da chave privada no cliente | `client/keystore` (`KeyVault`, `UnlockThrottle`)                          |
| B      | Anexos grandes cifrados por blocos   | `client/transfer` (`ChunkedEncryptor`, `ChunkedDecryptor`, `Attachments`) |
| C      | Credenciais temporárias (tokens)     | `relay/token` (`TokenService`)                                            |

---

## O que faz

- **Registo e autenticação** por desafio-resposta com Ed25519; o cliente também verifica que fala com o relay certo.
- **Mensagens ponta a ponta**: X25519 efémera + HKDF + AES-256-GCM, com assinatura Ed25519 do remetente. O relay nunca vê o conteúdo.
- **Entrega imediata** a quem está ligado e **armazenamento diferido** (com limites e validade) para quem está offline.
- **Anexos até 8 MiB**, cifrados por blocos, com deteção de blocos alterados, trocados, removidos ou de ficheiros cortados.
- **Cofre de chaves** protegido por palavra-passe (PBKDF2-HMAC-SHA-256, 600 000 iterações, AES-256-GCM) e atraso crescente após palavras-passe erradas.
- **Tokens com MAC** (HMAC-SHA-256), validade de 5 minutos, renováveis até 1 hora.
- **Confirmação de impressões digitais** na primeira conversa com cada contacto (TOFU).

## Requisitos

- **JDK 21** (testado com 21.0.13). Não há dependências externas.
- Em Windows, usa o **Git Bash** para correr os scripts `.sh`.

## Compilar

```bash
./scripts/build.sh
```

Compila o código para `out/main` e os testes para `out/test`. Deve terminar com `build ok`.
Os scripts de arranque **não compilam**: corre sempre o `build.sh` depois de alterar o código.

## Executar

### 1. Relay

```bash
./scripts/run-relay.sh 5000
```

No primeiro arranque cria a identidade do relay em `data/relay.key` (privada, não versionar) e `data/relay.pub` (pública). Mostra a impressão digital do relay.

### 2. Clientes (um terminal por cliente)

```bash
./scripts/run-client.sh 127.0.0.1 5000 data/relay.pub
```

O terceiro argumento é a chave pública do relay. O cliente só confia num relay que prove ter a chave privada correspondente. Para correr os clientes noutra máquina, copia o `relay.pub` para lá.

### Comandos do cliente

| Comando                    | O que faz                                                               |
| -------------------------- | ----------------------------------------------------------------------- |
| `register <id>`            | cria o cofre com palavra-passe, regista no relay e autentica            |
| `login <id>`               | abre o cofre e autentica (já registado); levanta as mensagens guardadas |
| `lookup <id>`              | pesquisa um utilizador e mostra a impressão digital                     |
| `send <id> <texto>`        | envia uma mensagem cifrada                                              |
| `sendfile <id> <ficheiro>` | envia um anexo (até 8 MiB)                                              |
| `me`                       | mostra o teu id e a tua impressão digital                               |
| `help`, `quit`             | ajuda e saída                                                           |

Os identificadores têm 1 a 32 caracteres (`A-Z a-z 0-9 . _ -`) e **distinguem maiúsculas de minúsculas**.
Os anexos recebidos ficam em `data/client/downloads/<utilizador>/`.

### Exemplo rápido

```text
# terminal 2                          # terminal 3
> register alice                      > register miguel
> send miguel olá Miguel              [12:00:01] alice: olá Miguel
> sendfile miguel foto.png            anexo recebido de 'alice': foto.png ...
```

## Testes

```bash
./scripts/test.sh
```

Compila e corre todos os testes com um executor próprio (`TestRunner`, sem JUnit). Resultado esperado: **137 ok, 0 falhas**.

| Tipo              | Testes                                                                                                                                                                                                                                                    |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Unitários         | `BytesKdfTest`, `CodecTest`, `FrameTest`, `EnvelopeTest`, `ProofsTest`, `RelayIdentityTest`, `KeyVaultTest`, `UnlockThrottleTest`, `TokenTest`, `StoreTest`, `ChunkedTest`, `ChunkedBigFileTest`, `AttachmentsTest`, `SmokeTest` |
| Protocolo e relay | `AuthTest` (registo, autenticação, envio, tokens, `FETCH`, limites)                                                                                                                                                                                       |
| Fluxos completos  | `ClientFlowTest` (cliente contra o `FakeRelay`, um relay falso que se porta mal de propósito), `IntegrationTest` (cliente real contra relay real, incluindo anexos)                                                                                       |

## Estrutura do código

```text
src/main/java/mensageiro/
├── common/
│   ├── protocol/   Frame, Codec, MessageType, ProtocolException   (trama e codificação)
│   └── crypto/     Envelope, Proofs, Registration, Keys, Kdf, Bytes
├── relay/
│   ├── RelayMain, RelayServer
│   ├── auth/       Authenticator, Directory, RelayIdentity
│   ├── net/        ClientHandler, Sessions
│   ├── store/      MessageStore                                    (mensagens pendentes)
│   └── token/      TokenService                                    (módulo C)
└── client/
    ├── ClientMain, ClientSession
    ├── ui/         Cli
    ├── net/        RelayConnection
    ├── keystore/   KeyVault, UnlockThrottle, Identity              (módulo A)
    ├── transfer/   ChunkedEncryptor, ChunkedDecryptor, Attachments (módulo B)
    └── trust/      Contacts                                        (TOFU)
src/test/java/mensageiro/   testes, FakeRelay, TestRunner, Asserts
scripts/                    build.sh, run-relay.sh, run-client.sh, test.sh
```

## Protocolo em resumo

Trama TCP: `u32 comprimento | u8 tipo | payload` (máximo 1 MiB, verificado antes de alocar memória).
Mensagens: `REGISTER`, `LOOKUP`, `AUTH_HELLO` → `CHALLENGE` → `AUTH` → `AUTH_OK` (com token), `SEND` / `DELIVER`, `FETCH`, `RENEW` e `ERROR`.
O formato completo está no documento de arquitetura.

## Limitações assumidas

- **Sem canal cifrado** entre cliente e relay (sem TLS, por requisito): o conteúdo está protegido pelo envelope, mas os metadados e os tokens são visíveis na rede.
- **O relay guarda tudo em memória**: reiniciá-lo apaga registos e mensagens pendentes. A chave do relay está em claro em `data/relay.key`.
- **Impressões digitais (TOFU)** só vivem em memória, por isso perdem-se quando o cliente fecha.
- **Tokens sem revogação**: um token roubado vale até expirar (5 minutos).
- O relay vê **metadados** (quem fala com quem, quando, tamanhos).
- **Anexos em memória no transporte**: a cifra e a decifra por blocos são em fluxo (testadas com 128 MiB em 32 MiB de memória), mas o envio e a receção juntam o anexo cifrado em memória (máximo 8 MiB).
- **Repetição de mensagens**: o cliente descarta mensagens repetidas pelo `msgId`, mas só enquanto está aberto. O `timestamp` do envelope não é verificado.
- A análise completa está no **relatório de ameaças**.

## Utilização de IA

Declarada no relatório de ameaças (secção 7).