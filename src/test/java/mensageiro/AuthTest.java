package mensageiro;

import mensageiro.common.crypto.Proofs;
import mensageiro.common.protocol.*;
import mensageiro.common.crypto.Envelope;
import mensageiro.common.crypto.Registration;
import mensageiro.relay.RelayServer;
import mensageiro.relay.auth.RelayIdentity;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Testes do relay com um servidor e clientes REAIS (sockets TCP numa porta livre).
 * Cada teste arranca o seu próprio relay, com identidade nova.
 */
public final class AuthTest {

    private static void check(boolean c, String m) { if (!c) throw new AssertionError(m); }
    private static final SecureRandom RANDOM = new SecureRandom();

    // ---------- auxiliares: um mini-cliente de teste ----------
    private static final class Cliente implements AutoCloseable {
        final Socket socket;
        final InputStream in;
        final OutputStream out;
        final String user;
        final KeyPair sign, kex;
        byte[] token = new byte[0];                         // token recebido no AUTH_OK

        Cliente(int porta, String user) throws Exception {
            socket = new Socket("127.0.0.1", porta);
            socket.setSoTimeout(5000);                      // um teste nunca fica pendurado
            in = socket.getInputStream();
            out = socket.getOutputStream();
            this.user = user;
            sign = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            kex = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        }
        void enviar(MessageType t, byte[] payload) throws IOException { Frame.write(out, t, payload); }
        Frame.Message receber() throws IOException { return Frame.read(in); }
        @Override public void close() throws IOException { socket.close(); }

        /** REGISTER com a prova assinada por 'chaveProva' (a do cliente, ou outra, para testar fraudes). */
        Frame.Message registar(KeyPair chaveProva) throws Exception {
            byte[] ps = sign.getPublic().getEncoded(), pk = kex.getPublic().getEncoded();
            byte[] prova = Proofs.signRegister(chaveProva.getPrivate(), user, ps, pk);
            enviar(MessageType.REGISTER, new Codec.Writer().string(user).bytes(ps).bytes(pk).bytes(prova).toByteArray());
            return receber();
        }
        Frame.Message registar() throws Exception { return registar(sign); }

        /** Handshake completo. Devolve a resposta final (AUTH_OK ou ERROR). */
        Frame.Message autenticar(byte[] relayPub) throws Exception {
            enviar(MessageType.AUTH_HELLO, new Codec.Writer().string(user).toByteArray());
            var ch = receber();
            check(ch.type() == MessageType.CHALLENGE, "esperava CHALLENGE, veio " + ch.type());
            var r = new Codec.Reader(ch.payload());
            byte[] nonce = r.bytes(64), sigRelay = r.bytes(128);
            // O CLIENTE verifica que o relay é o verdadeiro (é o que impede um relay falso)
            check(Proofs.verifyRelayChallenge(relayPub, user, nonce, sigRelay), "assinatura do relay inválida");
            byte[] sig = Proofs.signAuth(sign.getPrivate(), user, nonce);
            enviar(MessageType.AUTH, new Codec.Writer().bytes(sig).toByteArray());
            var resp = receber();
            if (resp.type() == MessageType.AUTH_OK) {
                token = new Codec.Reader(resp.payload()).bytes(256);   // guarda o token para os pedidos seguintes
            }
            return resp;
        }
    }

    private static RelayIdentity novaIdentidade() throws Exception {
        return RelayIdentity.loadOrCreate(Files.createTempDirectory("relay"));
    }

    /** Envelope real (o da Jessica) de 'de' para 'para'. */
    private static byte[] envelope(Cliente de, String para, java.security.PublicKey agreePara, String texto) throws Exception {
        return Envelope.seal(texto.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                de.user, de.sign.getPrivate(), para, agreePara);
    }

    private static void esperaErro(Frame.Message m, String quando) {
        check(m != null && m.type() == MessageType.ERROR, quando + ": esperava ERROR, veio " + (m == null ? "nada" : m.type()));
    }

    // ---------- testes ----------

    // Registo + autenticação mútua completa (o cliente verifica o relay, o relay verifica o cliente)
    static void testRegistoEAutenticacao() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            try (var alice = new Cliente(porta, "alice")) {
                check(alice.registar().type() == MessageType.REGISTER_OK, "registo devia ser aceite");
                check(alice.autenticar(id.publicKeyBytes()).type() == MessageType.AUTH_OK, "autenticação devia ser aceite");
            }
        }
    }

    // Quem regista com a assinatura de OUTRA chave (não tem a chave privada) é recusado
    static void testRegistoSemProvaDePosseRecusado() throws Exception {
        try (var relay = new RelayServer(novaIdentidade())) {
            int porta = relay.start(0);
            try (var mallory = new Cliente(porta, "mallory")) {
                var outraChave = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                esperaErro(mallory.registar(outraChave), "prova com outra chave");
            }
        }
    }

    // Um nome já registado não pode ser registado outra vez com outras chaves
    static void testNomeRepetidoRecusado() throws Exception {
        try (var relay = new RelayServer(novaIdentidade())) {
            int porta = relay.start(0);
            try (var a = new Cliente(porta, "alice"); var intruso = new Cliente(porta, "alice")) {
                check(a.registar().type() == MessageType.REGISTER_OK, "1.º registo");
                esperaErro(intruso.registar(), "2.º registo com o mesmo nome");
            }
        }
    }

    // Os nomes do cliente (com '.', '-' e maiúsculas) são aceites
    static void testNomeComPontoEHifenAceite() throws Exception {
        try (var relay = new RelayServer(novaIdentidade())) {
            int porta = relay.start(0);
            try (var c = new Cliente(porta, "Ana.Silva-2")) {
                check(c.registar().type() == MessageType.REGISTER_OK, "nome do cliente devia ser aceite");
            }
        }
    }

    // Nomes inválidos são recusados
    static void testNomeInvalidoRecusado() throws Exception {
        try (var relay = new RelayServer(novaIdentidade())) {
            int porta = relay.start(0);
            try (var c = new Cliente(porta, "Ana Maria!")) {
                esperaErro(c.registar(), "nome inválido");
            }
        }
    }

    // Relay falso (outras chaves): o cliente deteta que a assinatura do desafio não verifica
    static void testRelayFalsoDetetadoPeloCliente() throws Exception {
        var falso = novaIdentidade();
        var verdadeiro = novaIdentidade();
        try (var relayFalso = new RelayServer(falso)) {
            int porta = relayFalso.start(0);
            try (var alice = new Cliente(porta, "alice")) {
                alice.registar();
                boolean detetado = false;
                try {
                    // O cliente tem a chave do relay VERDADEIRO, mas está a falar com o falso
                    alice.autenticar(verdadeiro.publicKeyBytes());
                } catch (AssertionError e) {
                    detetado = e.getMessage().contains("assinatura do relay inválida");
                }
                check(detetado, "o cliente devia ter detetado o relay falso");
            }
        }
    }

    // Quem responde ao desafio com uma chave que não é a do utilizador é recusado
    static void testAutenticacaoComChaveErradaRecusada() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            try (var alice = new Cliente(porta, "alice"); var intruso = new Cliente(porta, "alice")) {
                alice.registar();
                // O intruso conhece o nome "alice" mas não tem a chave privada dela
                var resp = intruso.autenticar(id.publicKeyBytes());
                esperaErro(resp, "autenticação com chave errada");
            }
        }
    }

    // Replay: a resposta (válida) de uma ligação antiga não serve numa ligação nova
    static void testReplayDaAutenticacaoRecusado() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);

            byte[] sigAntiga, nonce1;
            try (var alice = new Cliente(porta, "alice")) {
                alice.registar();
                alice.enviar(MessageType.AUTH_HELLO, new Codec.Writer().string("alice").toByteArray());
                nonce1 = new Codec.Reader(alice.receber().payload()).bytes(64);
                sigAntiga = Proofs.signAuth(alice.sign.getPrivate(), "alice", nonce1);
                alice.enviar(MessageType.AUTH, new Codec.Writer().bytes(sigAntiga).toByteArray());
                check(alice.receber().type() == MessageType.AUTH_OK, "a ligação legítima devia autenticar");
            }
            // Um atacante captura sigAntiga e tenta reutilizá-la numa ligação nova
            try (var atacante = new Cliente(porta, "alice")) {
                atacante.enviar(MessageType.AUTH_HELLO, new Codec.Writer().string("alice").toByteArray());
                byte[] nonce2 = new Codec.Reader(atacante.receber().payload()).bytes(64);
                check(!Arrays.equals(nonce1, nonce2), "o relay devia usar um nonce novo em cada ligação");
                atacante.enviar(MessageType.AUTH, new Codec.Writer().bytes(sigAntiga).toByteArray());
                esperaErro(atacante.receber(), "replay da autenticação");
            }
        }
    }

    // Sem autenticação não se envia nem se pesquisa
    static void testSemAutenticacaoRecusado() throws Exception {
        try (var relay = new RelayServer(novaIdentidade())) {
            int porta = relay.start(0);
            try (var c = new Cliente(porta, "alice")) {
                c.registar();
                c.enviar(MessageType.SEND, new Codec.Writer().string("bob").bytes(new byte[]{1}).toByteArray());
                esperaErro(c.receber(), "SEND sem autenticação");
                c.enviar(MessageType.LOOKUP, new Codec.Writer().string("bob").toByteArray());
                esperaErro(c.receber(), "LOOKUP sem autenticação");
            }
        }
    }

    // Descoberta + envio: o LOOKUP traz a prova de registo e o relay entrega o envelope sem o alterar
    static void testDescobertaEEnvioEntreDoisClientes() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            try (var alice = new Cliente(porta, "alice"); var bob = new Cliente(porta, "bob")) {
                alice.registar(); bob.registar();
                check(alice.autenticar(id.publicKeyBytes()).type() == MessageType.AUTH_OK, "alice autentica");
                check(bob.autenticar(id.publicKeyBytes()).type() == MessageType.AUTH_OK, "bob autentica");

                // Descoberta: o LOOKUP_OK é uma Registration (id, chaves, prova)
                alice.enviar(MessageType.LOOKUP, new Codec.Writer().string("bob").toByteArray());
                var lk = alice.receber();
                check(lk.type() == MessageType.LOOKUP_OK, "lookup");
                var reg = Registration.decode(lk.payload());
                check(reg.userId().equals("bob") && Arrays.equals(reg.signPub(), bob.sign.getPublic().getEncoded()), "chaves do bob");
                check(Arrays.equals(reg.agreePub(), bob.kex.getPublic().getEncoded()), "chave de acordo do bob");
                check(reg.valid(), "a prova de registo devia vir e verificar");

                // Envio: o relay entrega o envelope tal e qual, e o bob consegue abri-lo
                byte[] env = envelope(alice, "bob", bob.kex.getPublic(), "olá bob");
                alice.enviar(MessageType.SEND, env);
                check(alice.receber().type() == MessageType.SEND_OK, "SEND_OK");

                var entrega = bob.receber();
                check(entrega.type() == MessageType.DELIVER, "bob devia receber DELIVER");
                check(Arrays.equals(env, entrega.payload()), "o envelope devia chegar intacto");
                var aberto = Envelope.open(entrega.payload(), "alice", alice.sign.getPublic(), "bob", bob.kex);
                check(new String(aberto.plaintext(), java.nio.charset.StandardCharsets.UTF_8).equals("olá bob"), "texto");
            }
        }
    }

    // Enviar para um utilizador que não existe dá erro
    static void testDestinatarioDesconhecidoDaErro() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            try (var alice = new Cliente(porta, "alice")) {
                alice.registar();
                alice.autenticar(id.publicKeyBytes());
                var pkQualquer = KeyPairGenerator.getInstance("X25519").generateKeyPair().getPublic();
                alice.enviar(MessageType.SEND, envelope(alice, "ninguem", pkQualquer, "olá"));
                esperaErro(alice.receber(), "destinatário inexistente");
            }
        }
    }

     // O remetente do envelope tem de ser o utilizador autenticado
    static void testRemetenteForjadoRecusado() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            try (var alice = new Cliente(porta, "alice"); var bob = new Cliente(porta, "bob")) {
                alice.registar(); bob.registar();
                alice.autenticar(id.publicKeyBytes());
                // A alice fabrica um envelope que diz ser do "bob"
                byte[] falso = Envelope.seal(new byte[]{1}, "bob", alice.sign.getPrivate(), "bob", bob.kex.getPublic());
                alice.enviar(MessageType.SEND, falso);
                esperaErro(alice.receber(), "remetente forjado");
            }
        }
    }

    // Frame com comprimento de 2 GB: o relay responde ERROR e fecha, sem tentar reservar a memória
    static void testFrameGiganteFechaALigacao() throws Exception {
        try (var relay = new RelayServer(novaIdentidade())) {
            int porta = relay.start(0);
            try (var c = new Cliente(porta, "alice")) {
                c.out.write(new byte[]{0x7F, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 9});
                c.out.flush();
                esperaErro(c.receber(), "frame gigante");
                try { check(c.receber() == null, "a ligação devia ter sido fechada"); }
                catch (IOException fechada) { /* reset da ligação: também conta como fechada */ }
            }
        }
    }

    // Vários clientes ao mesmo tempo: nenhum bloqueia os outros
    static void testVariosClientesEmSimultaneo() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            int n = 20;
            var falhas = new java.util.concurrent.ConcurrentLinkedQueue<Throwable>();
            var threads = new Thread[n];
            for (int i = 0; i < n; i++) {
                final String nome = "user" + i;
                threads[i] = new Thread(() -> {
                    try (var c = new Cliente(porta, nome)) {
                        check(c.registar().type() == MessageType.REGISTER_OK, "registo " + nome);
                        check(c.autenticar(id.publicKeyBytes()).type() == MessageType.AUTH_OK, "auth " + nome);
                    } catch (Throwable t) { falhas.add(t); }
                });
                threads[i].start();
            }
            for (var t : threads) t.join(15000);
            check(falhas.isEmpty(), "falhas em clientes simultâneos: " + falhas);
        }
    }

        // ---------- armazenamento diferido e tokens ----------

    /** Envia um FETCH com o token dado e devolve a resposta (FETCH_OK ou ERROR). */
    private static Frame.Message pedirFetch(Cliente c, byte[] token, java.util.List<byte[]> ids) throws Exception {
        var w = new Codec.Writer().bytes(token).u32(ids.size());
        for (byte[] i : ids) w.bytes(i);
        c.enviar(MessageType.FETCH, w.toByteArray());
        return c.receber();
    }

    /** FETCH com o token do próprio cliente; devolve os pares {msgId, envelope} recebidos. */
    private static java.util.List<byte[][]> fetch(Cliente c, java.util.List<byte[]> ids) throws Exception {
        var resp = pedirFetch(c, c.token, ids);
        check(resp.type() == MessageType.FETCH_OK, "esperava FETCH_OK, veio " + resp.type());
        var r = new Codec.Reader(resp.payload());
        r.u8();
        long n = r.u32();
        var lista = new java.util.ArrayList<byte[][]>();
        for (long i = 0; i < n; i++) {
            lista.add(new byte[][]{r.bytes(16), r.bytes(1 << 20)});
        }
        r.end();
        return lista;
    }

    // Mensagem para alguém offline fica guardada e é levantada no FETCH; confirmar apaga
    static void testMensagemOfflineEntregueNoFetch() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            try (var alice = new Cliente(porta, "alice"); var bob = new Cliente(porta, "bob")) {
                alice.registar(); bob.registar();
                alice.autenticar(id.publicKeyBytes());          // o bob ainda NÃO está ligado

                byte[] envelope = envelope(alice, "bob", bob.kex.getPublic(), "olá offline");
                alice.enviar(MessageType.SEND, envelope);
                check(alice.receber().type() == MessageType.SEND_OK, "SEND_OK mesmo com o bob offline");

                bob.autenticar(id.publicKeyBytes());
                var lote = fetch(bob, java.util.List.of());
                check(lote.size() == 1 && Arrays.equals(lote.get(0)[1], envelope), "o bob devia levantar o envelope intacto");
                // Sem confirmar, a mensagem continua lá
                check(fetch(bob, java.util.List.of()).size() == 1, "sem confirmação não se apaga");
                // Confirmando, apaga
                check(fetch(bob, java.util.List.of(lote.get(0)[0])).isEmpty(), "depois de confirmar não há nada");
            }
        }
    }

    // Um utilizador não consegue apagar as mensagens de outro com o msgId delas
    static void testFetchSoDaAsMensagensDoProprioUtilizador() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            try (var alice = new Cliente(porta, "alice"); var bob = new Cliente(porta, "bob");
                 var mallory = new Cliente(porta, "mallory")) {
                alice.registar(); bob.registar(); mallory.registar();
                alice.autenticar(id.publicKeyBytes());
                alice.enviar(MessageType.SEND, envelope(alice, "bob", bob.kex.getPublic(), "segredo"));
                byte[] msgId = new Codec.Reader(alice.receber().payload()).bytes(16);

                mallory.autenticar(id.publicKeyBytes());
                check(fetch(mallory, java.util.List.of(msgId)).isEmpty(), "a mallory não vê nada");

                bob.autenticar(id.publicKeyBytes());
                check(fetch(bob, java.util.List.of()).size() == 1, "a mensagem do bob não foi apagada pela mallory");
            }
        }
    }

    // FETCH sem autenticação é recusado
    static void testFetchSemAutenticacaoRecusado() throws Exception {
        try (var relay = new RelayServer(novaIdentidade())) {
            int porta = relay.start(0);
            try (var c = new Cliente(porta, "alice")) {
                esperaErro(pedirFetch(c, new byte[0], java.util.List.of()), "FETCH sem autenticação");
            }
        }
    }

    // O AUTH_OK traz um token não vazio
    static void testAuthOkTrazToken() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            try (var alice = new Cliente(porta, "alice")) {
                alice.registar();
                alice.autenticar(id.publicKeyBytes());
                check(alice.token.length > 0, "o AUTH_OK devia trazer um token");
            }
        }
    }

    // Token alterado é recusado
    static void testFetchComTokenAlteradoRecusado() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            try (var alice = new Cliente(porta, "alice")) {
                alice.registar();
                alice.autenticar(id.publicKeyBytes());
                byte[] adulterado = alice.token.clone();
                adulterado[adulterado.length - 1] ^= 1;          // estraga o MAC
                esperaErro(pedirFetch(alice, adulterado, java.util.List.of()), "token alterado");
            }
        }
    }

    // Token de OUTRO utilizador é recusado (mesmo sendo válido)
    static void testTokenDeOutroUtilizadorRecusado() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            try (var alice = new Cliente(porta, "alice"); var mallory = new Cliente(porta, "mallory")) {
                alice.registar(); mallory.registar();
                alice.autenticar(id.publicKeyBytes());
                mallory.autenticar(id.publicKeyBytes());
                // A mallory apresenta o token (válido) da alice na ligação dela
                esperaErro(pedirFetch(mallory, alice.token, java.util.List.of()), "token de outro utilizador");
            }
        }
    }

    // Renovar dá um token novo que funciona
    static void testRenovarToken() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            try (var alice = new Cliente(porta, "alice")) {
                alice.registar();
                alice.autenticar(id.publicKeyBytes());
                alice.enviar(MessageType.RENEW, new Codec.Writer().bytes(alice.token).toByteArray());
                var resp = alice.receber();
                check(resp.type() == MessageType.RENEW_OK, "esperava RENEW_OK, veio " + resp.type());
                var r = new Codec.Reader(resp.payload());
                alice.token = r.bytes(256);
                long expira = r.u64();
                r.end();
                check(expira > System.currentTimeMillis(), "a nova expiração devia estar no futuro");
                check(fetch(alice, java.util.List.of()).isEmpty(), "o token renovado devia funcionar");
            }
        }
    }

    // Renovar com um token inválido é recusado
    static void testRenovarComTokenInvalidoRecusado() throws Exception {
        var id = novaIdentidade();
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            try (var alice = new Cliente(porta, "alice")) {
                alice.registar();
                alice.autenticar(id.publicKeyBytes());
                alice.enviar(MessageType.RENEW, new Codec.Writer().bytes(new byte[]{1, 2, 3}).toByteArray());
                esperaErro(alice.receber(), "renovar com token inválido");
            }
        }
    }

}