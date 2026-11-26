package mensageiro;

import mensageiro.client.ClientSession;
import mensageiro.client.keystore.Identity;
import mensageiro.relay.RelayServer;
import mensageiro.relay.auth.RelayIdentity;

import java.nio.file.Files;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static mensageiro.Asserts.*;

/** Cliente REAL (ClientSession) contra o relay REAL (RelayServer), sem fakes. */
public final class IntegrationTest {

    private static ClientSession sessao(int porta, byte[] relayPub, BlockingQueue<ClientSession.Received> inbox)
            throws Exception {
        return new ClientSession("127.0.0.1", porta, relayPub, inbox::add, w -> { });
    }

    private static ClientSession.Received proxima(BlockingQueue<ClientSession.Received> inbox) throws Exception {
        ClientSession.Received r = inbox.poll(5, TimeUnit.SECONDS);
        assertTrue(r != null, "devia ter chegado uma mensagem");
        return r;
    }

    // Dois clientes ligados: a mensagem chega e é decifrada
    static void testMensagemEntreClientesLigados() throws Exception {
        var id = RelayIdentity.loadOrCreate(Files.createTempDirectory("relay-int"));
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            var inboxB = new LinkedBlockingQueue<ClientSession.Received>();
            try (var a = sessao(porta, id.publicKeyBytes(), new LinkedBlockingQueue<>());
                 var b = sessao(porta, id.publicKeyBytes(), inboxB)) {
                a.register(Identity.generate("alice"));
                b.register(Identity.generate("bob"));
                a.send("bob", "olá bob");
                var r = proxima(inboxB);
                assertEquals("alice", r.from(), "remetente");
                assertEquals("olá bob", r.text(), "texto");
            }
        }
    }

    // O destinatário está offline: a mensagem fica guardada e chega no login (FETCH)
    static void testMensagemOfflineChegaNoLogin() throws Exception {
        var id = RelayIdentity.loadOrCreate(Files.createTempDirectory("relay-int"));
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            Identity bob = Identity.generate("bob");
            try (var b0 = sessao(porta, id.publicKeyBytes(), new LinkedBlockingQueue<>())) {
                b0.register(bob);                       // o bob regista-se e sai
            }
            Thread.sleep(300);                          // dá tempo ao relay para ver que o bob saiu
            try (var a = sessao(porta, id.publicKeyBytes(), new LinkedBlockingQueue<>())) {
                a.register(Identity.generate("alice"));
                a.send("bob", "para quem está offline");
            }
            var inboxB = new LinkedBlockingQueue<ClientSession.Received>();
            try (var b1 = sessao(porta, id.publicKeyBytes(), inboxB)) {
                b1.login(bob);                          // login() faz FETCH
                var r = proxima(inboxB);
                assertEquals("alice", r.from(), "remetente");
                assertEquals("para quem está offline", r.text(), "texto");
            }
        }
    }
}