package mensageiro.client.keystore;

import java.util.HashMap;
import java.util.Map;

/**
 * Atraso crescente após tentativas falhadas de desbloqueio do cofre (Módulo A).
 *
 * Atraso após a n-ésima palavra-passe errada seguida: 1, 2, 4, 8, 16 e depois 30 s (tecto).
 * Uma palavra-passe certa repõe o contador desse utilizador.
 *
 * Limite assumido: o contador vive em memória e o atraso só trava quem usa ESTA aplicação.
 * Um atacante que copie o ficheiro do cofre testa palavras-passe offline sem passar por aqui;
 * contra esse ataque só protegem o PBKDF2 (iterações) e a força da palavra-passe.
 */
public final class UnlockThrottle {

    /** Quem espera. Nos testes é substituído para não esperar de verdade. */
    @FunctionalInterface
    public interface Sleeper { void sleep(long ms) throws InterruptedException; }

    public static final long BASE_MS = 1_000;
    public static final long MAX_MS = 30_000;
    private static final int MAX_SHIFT = 5;   // 1000 << 5 = 32 000, já acima do tecto

    private final Map<String, Integer> failures = new HashMap<>();
    private final Sleeper sleeper;

    public UnlockThrottle() { this(Thread::sleep); }

    public UnlockThrottle(Sleeper sleeper) { this.sleeper = sleeper; }

    /** Atraso (ms) depois de n falhas seguidas. */
    public static long delayFor(int n) {
        if (n < 1) return 0;
        return Math.min(BASE_MS << Math.min(n - 1, MAX_SHIFT), MAX_MS);
    }

    /** Regista uma palavra-passe errada e devolve o atraso (ms) que deve ser aplicado. */
    public synchronized long recordFailure(String userId) {
        int n = failures.merge(userId, 1, Integer::sum);
        return delayFor(n);
    }

    /** Palavra-passe certa: o contador desse utilizador volta a zero. */
    public synchronized void recordSuccess(String userId) {
        failures.remove(userId);
    }

    public synchronized int failures(String userId) {
        return failures.getOrDefault(userId, 0);
    }

    /** Espera o atraso indicado (fora do synchronized, para não bloquear outros utilizadores). */
    public void await(long ms) {
        try {
            sleeper.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
