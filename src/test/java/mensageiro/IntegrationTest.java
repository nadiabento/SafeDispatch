package mensageiro;

import mensageiro.client.ClientSession;
import mensageiro.client.keystore.Identity;
import mensageiro.relay.RelayServer;
import mensageiro.relay.auth.RelayIdentity;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Random;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static mensageiro.Asserts.*;

/** Cliente REAL (ClientSession) contra o relay REAL (RelayServer), sem fakes. */
public final class IntegrationTest {

    /** Espera (até 10 s) por uma mensagem cujo texto comece por 'prefixo', ignorando as anteriores. */
    private static ClientSession.Received esperar(BlockingQueue<ClientSession.Received> inbox, String prefixo)
            throws Exception {
        long fim = System.currentTimeMillis() + 10_000;
        while (true) {
            long resta = Math.max(1, fim - System.currentTimeMillis());
            ClientSession.Received r = inbox.poll(resta, TimeUnit.MILLISECONDS);
            assertTrue(r != null, "devia ter chegado uma mensagem começada por '" + prefixo + "'");
            if (r.text().startsWith(prefixo)) return r;
        }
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

        // Anexo de 600 KB entre dois clientes ligados: chega, verifica e o ficheiro é idêntico
    static void testAnexoEntreClientesLigados() throws Exception {
        var id = RelayIdentity.loadOrCreate(Files.createTempDirectory("relay-int"));
        Path dir = Files.createTempDirectory("anexo-int");
        byte[] dados = new byte[600_000];
        new Random(3).nextBytes(dados);
        Path orig = dir.resolve("foto.bin");
        Files.write(orig, dados);
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            var inboxB = new LinkedBlockingQueue<ClientSession.Received>();
            try (var a = sessao(porta, id.publicKeyBytes(), new LinkedBlockingQueue<>());
                 var b = sessao(porta, id.publicKeyBytes(), inboxB)) {
                b.setDownloadDir(dir.resolve("recebidos"));
                a.register(Identity.generate("alice"));
                b.register(Identity.generate("bob"));
                a.sendFile("bob", orig);
                esperar(inboxB, "anexo recebido");
                byte[] recebido = Files.readAllBytes(dir.resolve("recebidos").resolve("bob").resolve("foto.bin"));
                assertArrayEquals(dados, recebido, "o anexo recebido devia ser igual ao enviado");
            }
        }
    }

    // O destinatário está offline: o anexo fica guardado no relay e chega no login
    static void testAnexoOfflineChegaNoLogin() throws Exception {
        var id = RelayIdentity.loadOrCreate(Files.createTempDirectory("relay-int"));
        Path dir = Files.createTempDirectory("anexo-int");
        byte[] dados = new byte[300_000];
        new Random(4).nextBytes(dados);
        Path orig = dir.resolve("doc.bin");
        Files.write(orig, dados);
        try (var relay = new RelayServer(id)) {
            int porta = relay.start(0);
            Identity bob = Identity.generate("bob");
            try (var b0 = sessao(porta, id.publicKeyBytes(), new LinkedBlockingQueue<>())) {
                b0.register(bob);
            }
            Thread.sleep(300);
            try (var a = sessao(porta, id.publicKeyBytes(), new LinkedBlockingQueue<>())) {
                a.register(Identity.generate("alice"));
                a.sendFile("bob", orig);
            }
            var inboxB = new LinkedBlockingQueue<ClientSession.Received>();
            try (var b1 = sessao(porta, id.publicKeyBytes(), inboxB)) {
                b1.setDownloadDir(dir.resolve("recebidos"));
                b1.login(bob);
                esperar(inboxB, "anexo recebido");
                byte[] recebido = Files.readAllBytes(dir.resolve("recebidos").resolve("bob").resolve("doc.bin"));
                assertArrayEquals(dados, recebido, "o anexo recebido devia ser igual ao enviado");
            }
        }
    }

    private static ClientSession sessao(int porta, byte[] relayPub, BlockingQueue<ClientSession.Received> inbox)
            throws Exception {
        return new ClientSession("127.0.0.1", porta, relayPub, inbox::add, w -> { });
    }
}