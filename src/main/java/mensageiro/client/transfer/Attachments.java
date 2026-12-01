package mensageiro.client.transfer;

import mensageiro.common.crypto.Bytes;
import mensageiro.common.protocol.Codec;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Envio e receção de anexos entre clientes (liga o Módulo B ao resto do sistema).
 *
 * O relay não sabe nada disto: cada mensagem de anexo é um texto-claro especial que vai dentro de um
 * Envelope normal (cifrado ponta a ponta). Formato do texto-claro (Codec):
 *   u8(0)  u8(tipo)  bytes(idAnexo 16)  ...
 *   tipo 1 = INÍCIO: bytes(nome UTF-8) u32(nº de partes) bytes(chave do ficheiro, 32)
 *   tipo 2 = PARTE : u32(índice) bytes(até 256 KiB do ficheiro já cifrado por blocos)
 * O primeiro byte 0 distingue um anexo de uma mensagem de texto (um texto digitado nunca começa por 0).
 *
 * Quem envia: prepare() devolve as mensagens pela ordem em que têm de ser enviadas.
 * Quem recebe: Receiver.accept() junta as partes e só guarda o ficheiro se TODOS os blocos verificarem.
 */
public final class Attachments {

    private Attachments() {}

    public static final int MAX_FILE = 8 * 1024 * 1024;   // tamanho máximo do ficheiro original
    static final int PART = 256 * 1024;                   // cada parte cabe num envelope e numa trama
    static final int MAX_PARTS = 40;                      // 8 MiB + sobrecarga dos blocos, com folga
    static final int MAX_NAME = 255;
    static final int MAX_PENDING = 8;                     // anexos por completar ao mesmo tempo
    private static final int ID_LEN = 16;
    private static final int KIND_START = 1;
    private static final int KIND_PART = 2;
    private static final SecureRandom RNG = new SecureRandom();

    /** Este texto-claro é um anexo (e não uma mensagem de texto)? */
    public static boolean isAttachment(byte[] plain) {
        return plain != null && plain.length >= 2 && plain[0] == 0;
    }

    // =====================================================================
    // ENVIAR
    // =====================================================================

    /** Cifra o ficheiro e devolve as mensagens a enviar, por ordem: primeiro o início, depois as partes. */
    public static List<byte[]> prepare(Path file) throws IOException, GeneralSecurityException {
        if (!Files.isRegularFile(file)) throw new NoSuchFileException(file.toString());
        if (Files.size(file) > MAX_FILE) {
            throw new IllegalArgumentException("ficheiro demasiado grande (máximo " + (MAX_FILE / (1024 * 1024)) + " MiB)");
        }
        byte[] nameBytes = file.getFileName().toString().getBytes(StandardCharsets.UTF_8);
        if (nameBytes.length > MAX_NAME) throw new IllegalArgumentException("nome do ficheiro demasiado longo");

        byte[] key = ChunkedEncryptor.newKey();              // chave nova só para este ficheiro
        ByteArrayOutputStream cipher = new ByteArrayOutputStream();
        try (InputStream in = Files.newInputStream(file)) {
            ChunkedEncryptor.encrypt(in, cipher, key);
        }
        byte[] ct = cipher.toByteArray();

        int total = (ct.length + PART - 1) / PART;
        if (total < 1 || total > MAX_PARTS) throw new IllegalArgumentException("ficheiro demasiado grande");

        byte[] id = new byte[ID_LEN];
        RNG.nextBytes(id);

        List<byte[]> out = new ArrayList<>();
        out.add(new Codec.Writer().u8(0).u8(KIND_START).bytes(id).bytes(nameBytes).u32(total).bytes(key).toByteArray());
        for (int i = 0; i < total; i++) {
            byte[] slice = Arrays.copyOfRange(ct, i * PART, Math.min(ct.length, (i + 1) * PART));
            out.add(new Codec.Writer().u8(0).u8(KIND_PART).bytes(id).u32(i).bytes(slice).toByteArray());
        }
        return out;
    }

    // =====================================================================
    // RECEBER
    // =====================================================================

    /** Um anexo à espera das partes que faltam. */
    private static final class Incoming {
        String name;
        int total;
        byte[] key;
        byte[][] parts;
        int got;
    }

    /** Junta as partes dos anexos recebidos de cada remetente e guarda os ficheiros numa pasta. */
    public static final class Receiver {
        private final Path dir;
        private final Map<String, Incoming> pending = new HashMap<>();

        public Receiver(Path dir) { this.dir = dir; }

        /**
         * Trata uma mensagem de anexo já verificada pelo Envelope. Devolve o texto a mostrar ao utilizador,
         * ou null se não há nada a mostrar. Lança exceção se a mensagem for inválida (é descartada).
         */
        public synchronized String accept(String from, byte[] plain) throws IOException, GeneralSecurityException {
            Codec.Reader r = new Codec.Reader(plain);
            if (r.u8() != 0) throw new IllegalArgumentException("não é um anexo");
            int kind = r.u8();
            byte[] id = r.bytes(ID_LEN);
            if (id.length != ID_LEN) throw new IllegalArgumentException("identificador de anexo inválido");
            String key = from + ":" + Bytes.toHex(id);        // o mesmo id de remetentes diferentes não se mistura

            if (kind == KIND_START) {
                byte[] nameBytes = r.bytes(MAX_NAME);
                long total = r.u32();
                byte[] fileKey = r.bytes(ChunkedEncryptor.KEY_LEN);
                r.end();
                if (total < 1 || total > MAX_PARTS) throw new IllegalArgumentException("número de partes inválido");
                if (fileKey.length != ChunkedEncryptor.KEY_LEN) throw new IllegalArgumentException("chave inválida");
                if (pending.containsKey(key)) throw new IllegalArgumentException("anexo repetido");
                if (pending.size() >= MAX_PENDING) throw new IllegalArgumentException("demasiados anexos por completar");
                Incoming in = new Incoming();
                in.name = new String(nameBytes, StandardCharsets.UTF_8);
                in.total = (int) total;
                in.key = fileKey;
                in.parts = new byte[in.total][];
                pending.put(key, in);
                return "a receber o anexo '" + safeName(in.name) + "' de '" + from + "' (" + total + " partes)";
            }

            if (kind == KIND_PART) {
                Incoming in = pending.get(key);
                if (in == null) throw new IllegalArgumentException("parte de um anexo que não foi anunciado");
                long idx = r.u32();
                byte[] data = r.bytes(PART);
                r.end();
                if (idx < 0 || idx >= in.total) throw new IllegalArgumentException("parte fora do intervalo");
                if (in.parts[(int) idx] != null) throw new IllegalArgumentException("parte repetida");
                in.parts[(int) idx] = data;
                in.got++;
                if (in.got < in.total) return null;
                pending.remove(key);
                return finish(from, in);
            }

            throw new IllegalArgumentException("tipo de anexo desconhecido");
        }

        /** Todas as partes chegaram: decifra para um ficheiro temporário e só o renomeia se tudo verificar. */
        private String finish(String from, Incoming in) throws IOException, GeneralSecurityException {
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            for (byte[] p : in.parts) all.writeBytes(p);

            Files.createDirectories(dir);
            Path target = freeName(safeName(in.name));
            if (!target.normalize().startsWith(dir.normalize())) throw new GeneralSecurityException("nome inválido");
            Path tmp = dir.resolve(target.getFileName() + ".part");
            try {
                try (OutputStream o = Files.newOutputStream(tmp)) {
                    ChunkedDecryptor.decrypt(new ByteArrayInputStream(all.toByteArray()), o, in.key);
                }
                Files.move(tmp, target);
            } catch (IOException | GeneralSecurityException | RuntimeException e) {
                Files.deleteIfExists(tmp);                    // um anexo inválido não deixa nada para trás
                throw e;
            }
            return "anexo recebido de '" + from + "': " + target.getFileName()
                    + " (" + Files.size(target) + " bytes) guardado em " + target;
        }

        /** Nunca sobrescreve: se o nome já existir, usa "nome (1).ext", "nome (2).ext", ... */
        private Path freeName(String name) {
            Path p = dir.resolve(name);
            if (!Files.exists(p)) return p;
            int dot = name.lastIndexOf('.');
            String base = dot > 0 ? name.substring(0, dot) : name;
            String ext = dot > 0 ? name.substring(dot) : "";
            for (int i = 1; i < 1000; i++) {
                p = dir.resolve(base + " (" + i + ")" + ext);
                if (!Files.exists(p)) return p;
            }
            throw new IllegalArgumentException("demasiados ficheiros com o mesmo nome");
        }
    }

    /**
     * O nome vem de quem enviou, por isso não é de confiança. Fica só o último componente, com letras,
     * dígitos e . _ - ( ) espaço; sem ponto no início (ficheiros ocultos e ".."), sem ponto ou espaço
     * no fim, com no máximo 100 caracteres e sem os nomes reservados do Windows (CON, NUL, COM1, ...).
     */
        public static String safeName(String raw) {
        String n = raw.replace('\\', '/');
        n = n.substring(n.lastIndexOf('/') + 1);
        n = n.replaceAll("[^\\p{L}\\p{N}._ ()-]", "_").strip();
        if (n.length() > 100) n = n.substring(0, 100);
        while (n.endsWith(".") || n.endsWith(" ")) n = n.substring(0, n.length() - 1);
        if (n.startsWith(".")) n = "_" + n.substring(1);
        if (n.isEmpty()) n = "anexo";
        if (n.matches("(?i)(con|prn|aux|nul|com[0-9]|lpt[0-9])(\\..*)?")) n = "_" + n;
        return n;
    }
}