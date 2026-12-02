package mensageiro;

import mensageiro.client.keystore.KeyVault;
import mensageiro.client.keystore.KeyVault.VaultException;
import mensageiro.client.keystore.UnlockThrottle;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static mensageiro.Asserts.*;

/** Módulo A: atraso crescente após tentativas falhadas de desbloqueio. */
public final class UnlockThrottleTest {

    private static final int FAST = 1000; // iterações baixas: aqui só interessa o atraso

    static void testAtrasoDobraAteAoTecto() {
        long[] esperado = {1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000};
        UnlockThrottle t = new UnlockThrottle(ms -> { });
        for (int i = 0; i < esperado.length; i++) {
            assertEquals(esperado[i], t.recordFailure("alice"), "atraso depois da falha " + (i + 1));
        }
        assertEquals(0L, UnlockThrottle.delayFor(0), "sem falhas não há atraso");
    }

    static void testSucessoRepoeOContador() {
        UnlockThrottle t = new UnlockThrottle(ms -> { });
        t.recordFailure("alice");
        t.recordFailure("alice");
        assertEquals(2, t.failures("alice"), "duas falhas");
        t.recordSuccess("alice");
        assertEquals(0, t.failures("alice"), "contador reposto");
        assertEquals(1000L, t.recordFailure("alice"), "volta a começar em 1 s");
    }

    static void testUtilizadoresSaoIndependentes() {
        UnlockThrottle t = new UnlockThrottle(ms -> { });
        t.recordFailure("alice");
        t.recordFailure("alice");
        assertEquals(1000L, t.recordFailure("miguel"), "o miguel não herda as falhas da alice");
    }

    static void testAwaitUsaOAtrasoPedido() {
        List<Long> esperas = new ArrayList<>();
        UnlockThrottle t = new UnlockThrottle(esperas::add);
        t.await(t.recordFailure("alice"));
        t.await(t.recordFailure("alice"));
        assertEquals(List.of(1000L, 2000L), esperas, "esperas pedidas ao relógio");
    }

    /** Com o cofre a sério: palavra-passe errada falha, o atraso cresce, a certa repõe tudo. */
    static void testComCofreReal() throws Exception {
        Path dir = Files.createTempDirectory("sdthrottle");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("alice.vault");
        KeyVault.create(file, "alice", "password-certa".toCharArray(), FAST);

        UnlockThrottle t = new UnlockThrottle(ms -> { });
        long[] esperado = {1000, 2000, 4000};
        for (long e : esperado) {
            assertThrows(VaultException.class, () -> KeyVault.unlock(file, "errada".toCharArray()), "palavra-passe errada");
            assertEquals(e, t.recordFailure("alice"), "atraso");
        }
        KeyVault.unlock(file, "password-certa".toCharArray());   // a certa ainda funciona
        t.recordSuccess("alice");
        assertEquals(0, t.failures("alice"), "contador reposto depois de entrar");
    }
}
