package mensageiro;

import mensageiro.client.transfer.ChunkedDecryptor;
import mensageiro.client.transfer.ChunkedEncryptor;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static mensageiro.Asserts.*;

/**
 * Módulo B: cifra por blocos em fluxo, testada com um ficheiro grande.
 *
 * O teste corre o trabalho pesado num JVM filho com apenas 32 MiB de heap. Se o código carregasse o
 * ficheiro inteiro (128 MiB) em memória, o filho rebentava com OutOfMemoryError e o teste falhava.
 * Os dados são gerados e verificados por hash, nunca guardados em memória; o ficheiro cifrado vai
 * para o disco (ficheiro temporário).
 */
public final class ChunkedBigFileTest {

    private static final long MIB = 1024L * 1024L;

    // ---------------------------------------------------------------- teste (JVM principal)

    static void testFicheiroGrandeEmFluxo() throws Exception {
        String java = System.getProperty("java.home") + File.separator + "bin" + File.separator
                + (System.getProperty("os.name").toLowerCase().contains("win") ? "java.exe" : "java");
        List<String> cmd = new ArrayList<>(List.of(java, "-Xmx32m", "-cp", System.getProperty("java.class.path"),
                ChunkedBigFileTest.class.getName(), "128"));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String saida = new String(p.getInputStream().readAllBytes());
        assertTrue(p.waitFor(180, TimeUnit.SECONDS), "o JVM filho demorou demasiado");
        assertEquals(0, p.exitValue(), "JVM filho com 32 MiB de heap falhou:\n" + saida);
        assertTrue(saida.contains("GRANDE OK"), "o filho não confirmou o resultado:\n" + saida);
    }

    // ---------------------------------------------------------------- JVM filho

    public static void main(String[] args) throws Exception {
        long size = Long.parseLong(args[0]) * MIB;
        Path enc = Files.createTempFile("sdgrande", ".enc");
        try {
            byte[] key = ChunkedEncryptor.newKey();

            // 1) cifrar em fluxo: a origem gera os dados e calcula o SHA-256 do claro à medida que lê
            Source src = new Source(size);
            try (OutputStream o = new BufferedOutputStream(Files.newOutputStream(enc), 1 << 16)) {
                ChunkedEncryptor.encrypt(src, o, key);
            }
            byte[] hashClaro = src.digest();
            long tamCifrado = Files.size(enc);
            check(tamCifrado > size, "o cifrado devia ser maior que o claro (tags e cabeçalhos)");

            // 2) decifrar em fluxo para um destino que só calcula hash e conta bytes
            Sink sink = new Sink();
            try (InputStream in = new BufferedInputStream(Files.newInputStream(enc), 1 << 16)) {
                ChunkedDecryptor.decrypt(in, sink, key);
            }
            check(sink.count == size, "tamanho decifrado diferente: " + sink.count + " != " + size);
            check(MessageDigest.isEqual(hashClaro, sink.digest()), "o hash do decifrado não bate com o original");

            // 3) um byte alterado no último bloco do ficheiro grande é detetado
            try (RandomAccessFile f = new RandomAccessFile(enc.toFile(), "rw")) {
                long pos = f.length() - 5;
                f.seek(pos);
                int b = f.read();
                f.seek(pos);
                f.write(b ^ 0x01);
            }
            expectFalha(enc, key, "byte alterado no fim");

            // 4) ficheiro cortado (falta o fim): detetado
            try (RandomAccessFile f = new RandomAccessFile(enc.toFile(), "rw")) {
                f.setLength(f.length() - 70_000);
            }
            expectFalha(enc, key, "ficheiro cortado");

            System.out.println("GRANDE OK: " + (size / MIB) + " MiB com " + (Runtime.getRuntime().maxMemory() / MIB)
                    + " MiB de heap máxima");
        } finally {
            Files.deleteIfExists(enc);
        }
    }

    private static void expectFalha(Path enc, byte[] key, String oQue) throws IOException {
        try (InputStream in = new BufferedInputStream(Files.newInputStream(enc), 1 << 16)) {
            ChunkedDecryptor.decrypt(in, new Sink(), key);
        } catch (GeneralSecurityException e) {
            return;
        }
        throw new AssertionError("não detetado: " + oQue);
    }

    private static void check(boolean ok, String msg) {
        if (!ok) throw new AssertionError(msg);
    }

    /** Gera 'size' bytes determinísticos sem os guardar, e calcula o SHA-256 do que foi lido. */
    private static final class Source extends InputStream {
        private final MessageDigest md = sha256();
        private long left;
        private long x = 0x9E3779B97F4A7C15L;

        Source(long size) { this.left = size; }

        @Override public int read() { byte[] b = new byte[1]; return read(b, 0, 1) == -1 ? -1 : b[0] & 0xFF; }

        @Override public int read(byte[] b, int off, int len) {
            if (left == 0) return -1;
            int n = (int) Math.min(len, left);
            for (int i = 0; i < n; i++) {
                x ^= x << 13; x ^= x >>> 7; x ^= x << 17;     // xorshift64
                b[off + i] = (byte) x;
            }
            md.update(b, off, n);
            left -= n;
            return n;
        }

        byte[] digest() { return md.digest(); }
    }

    private static final class Sink extends OutputStream {
        private final MessageDigest md = sha256();
        long count;

        @Override public void write(int b) { md.update((byte) b); count++; }
        @Override public void write(byte[] b, int off, int len) { md.update(b, off, len); count += len; }
        byte[] digest() { return md.digest(); }
    }

    private static MessageDigest sha256() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
}
