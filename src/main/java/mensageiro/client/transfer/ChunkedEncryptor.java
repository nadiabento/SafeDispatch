package mensageiro.client.transfer;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

/**
 * Cifra um ficheiro grande por blocos (Módulo B).
 *
 * Porque não um único bloco AES-GCM: teria de caber tudo em memória, só se verificava a tag no fim,
 * e um erro obrigava a repetir tudo. Com blocos, cada um é autenticado à parte.
 *
 * Formato do resultado:
 *   cabeçalho = "SDCH" u8(versão) u32(tamanho do bloco) 8 bytes(prefixo do nonce)      (17 bytes)
 *   depois, por cada bloco:  u32(comprimento) cifra+tag(16 bytes)
 *
 * Por bloco i (i = 0, 1, 2, ...):
 *   - nonce = prefixo(8) + i (4 bytes)       -> um bloco fora de ordem dá nonce errado e a tag falha;
 *   - AAD   = cabeçalho + u8(último?)        -> cortar o fim ou acrescentar blocos faz a tag falhar;
 *   - chave = AES-256 própria do ficheiro (newKey()), nunca reutilizada noutro ficheiro.
 *
 * A chave tem de viajar para o destinatário dentro de uma mensagem cifrada (Envelope).
 */
public final class ChunkedEncryptor {

    private ChunkedEncryptor() {}

    // Partilhado com o ChunkedDecryptor: os dois têm de usar o mesmo formato.
    static final byte[] MAGIC = {'S', 'D', 'C', 'H'};
    static final int VERSION = 1;
    static final int PREFIX_LEN = 8;
    static final int TAG_LEN = 16;
    static final int KEY_LEN = 32;
    static final int HEADER_LEN = 4 + 1 + 4 + PREFIX_LEN;

    public static final int DEFAULT_CHUNK = 64 * 1024;
    static final int MAX_CHUNK = 1024 * 1024;       // tecto: um cabeçalho malicioso não nos faz alocar GB

    private static final SecureRandom RNG = new SecureRandom();

    /** Chave nova para UM ficheiro. */
    public static byte[] newKey() {
        byte[] k = new byte[KEY_LEN];
        RNG.nextBytes(k);
        return k;
    }

    public static void encrypt(InputStream in, OutputStream out, byte[] key)
            throws IOException, GeneralSecurityException {
        encrypt(in, out, key, DEFAULT_CHUNK);
    }

    public static void encrypt(InputStream in, OutputStream out, byte[] key, int chunkSize)
            throws IOException, GeneralSecurityException {
        if (key == null || key.length != KEY_LEN) throw new GeneralSecurityException("chave inválida");
        if (chunkSize < 1 || chunkSize > MAX_CHUNK) throw new GeneralSecurityException("tamanho de bloco inválido");

        byte[] prefix = new byte[PREFIX_LEN];
        RNG.nextBytes(prefix);
        byte[] header = header(chunkSize, prefix);
        SecretKeySpec k = new SecretKeySpec(key, "AES");

        DataOutputStream d = new DataOutputStream(out);
        d.write(header);

        // Lê sempre um bloco à frente: só assim se sabe se o actual é o último.
        // (Um ficheiro vazio produz um único bloco vazio, marcado como último.)
        byte[] cur = in.readNBytes(chunkSize);
        long counter = 0;
        while (true) {
            byte[] next = in.readNBytes(chunkSize);
            boolean last = next.length == 0;

            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, k, new GCMParameterSpec(TAG_LEN * 8, nonce(prefix, counter)));
            c.updateAAD(aad(header, last));
            byte[] ct = c.doFinal(cur);

            d.writeInt(ct.length);
            d.write(ct);

            if (last) break;
            cur = next;
            counter++;
            if (counter > 0xFFFFFFFFL) throw new GeneralSecurityException("ficheiro demasiado grande");
        }
        d.flush();
    }

    // ---- partilhado com o ChunkedDecryptor ----

    static byte[] header(int chunkSize, byte[] prefix) {
        return ByteBuffer.allocate(HEADER_LEN)
                .put(MAGIC).put((byte) VERSION).putInt(chunkSize).put(prefix).array();
    }

    /** nonce de 12 bytes = prefixo (8) + contador (4). */
    static byte[] nonce(byte[] prefix, long counter) {
        return ByteBuffer.allocate(12).put(prefix).putInt((int) counter).array();
    }

    /** dados associados: o cabeçalho inteiro + 1 byte "é o último bloco". */
    static byte[] aad(byte[] header, boolean last) {
        return ByteBuffer.allocate(header.length + 1).put(header).put((byte) (last ? 1 : 0)).array();
    }
}