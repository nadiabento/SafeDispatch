package mensageiro.relay.auth;

import mensageiro.common.crypto.Registration;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.spec.X509EncodedKeySpec;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Diretório de utilizadores do relay: nome -> chaves públicas e prova de registo.
 * Guardado em memória. É seguro para várias threads (ConcurrentHashMap).
 */
public final class Directory {

    /**
     * Um utilizador registado: o nome, a chave de assinatura (Ed25519), a de acordo de chave (X25519)
     * e a prova de posse. A prova é guardada para o LOOKUP a devolver: os clientes verificam-na
     * sozinhos, sem confiar no relay.
     */
    public record Entry(String user, byte[] pubSign, byte[] pubKex, byte[] prova) {}

    private final ConcurrentHashMap<String, Entry> users = new ConcurrentHashMap<>();

    /** A regra do nome é a mesma do cliente (Registration.validUserId), para os dois lados concordarem. */
    public static boolean nomeValido(String user) { return Registration.validUserId(user); }

    /** As chaves têm de ser mesmo chaves Ed25519 / X25519 válidas, e não bytes quaisquer. */
    static boolean chavesValidas(byte[] pubSign, byte[] pubKex) {
        try {
            KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(pubSign));
            KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(pubKex));
            return true;
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    /**
     * Acrescenta o utilizador. Devolve false se o nome já existe.
     * putIfAbsent é atómico: dois registos simultâneos com o mesmo nome nunca passam os dois.
     */
    public boolean adicionar(Entry e) { return users.putIfAbsent(e.user(), e) == null; }

    /** Devolve o utilizador, ou null se não existir. */
    public Entry procurar(String user) { return users.get(user); }
}