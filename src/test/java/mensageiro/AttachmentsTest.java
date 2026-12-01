package mensageiro;

import mensageiro.client.transfer.Attachments;
import mensageiro.client.transfer.ChunkedEncryptor;
import mensageiro.common.protocol.Codec;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.stream.Stream;

/** Testes do envio e receção de anexos (Módulo B ligado ao cliente). Sem rede: só Attachments. */
public final class AttachmentsTest {
    private static void check(boolean c, String m) { if (!c) throw new AssertionError(m); }

    private static Path ficheiro(Path dir, String nome, int n) throws IOException {
        byte[] b = new byte[n];
        new Random(7).nextBytes(b);
        Path f = dir.resolve(nome);
        Files.write(f, b);
        return f;
    }

    /** Entrega todas as mensagens ao recetor pela ordem dada; devolve o último texto que não era null. */
    private static String entregar(Attachments.Receiver r, List<byte[]> msgs) throws Exception {
        String ultimo = null;
        for (byte[] m : msgs) {
            String s = r.accept("alice", m);
            if (s != null) ultimo = s;
        }
        return ultimo;
    }

    private static List<String> nomes(Path dir) throws IOException {
        try (Stream<Path> s = Files.list(dir)) {
            List<String> l = new ArrayList<>();
            s.forEach(p -> l.add(p.getFileName().toString()));
            Collections.sort(l);
            return l;
        }
    }

    // Ida e volta com vários tamanhos: vazio, 1 byte, menos de uma parte, várias partes
    static void testIdaEVolta() throws Exception {
        Path orig = Files.createTempDirectory("sd-orig");
        for (int n : new int[]{0, 1, 1000, 600_000}) {
            Path f = ficheiro(orig, "dados" + n + ".bin", n);
            Path dest = Files.createTempDirectory("sd-dest");
            entregar(new Attachments.Receiver(dest), Attachments.prepare(f));
            Path rec = dest.resolve("dados" + n + ".bin");
            check(Files.exists(rec), "o ficheiro não foi guardado com " + n + " bytes");
            check(Arrays.equals(Files.readAllBytes(f), Files.readAllBytes(rec)), "conteúdo diferente com " + n + " bytes");
        }
    }

    // Receber duas vezes o mesmo ficheiro não sobrescreve o primeiro
    static void testNaoSobrescreve() throws Exception {
        Path orig = Files.createTempDirectory("sd-orig");
        Path f = ficheiro(orig, "x.bin", 500);
        Path dest = Files.createTempDirectory("sd-dest");
        var r = new Attachments.Receiver(dest);
        entregar(r, Attachments.prepare(f));
        entregar(r, Attachments.prepare(f));
        check(nomes(dest).equals(List.of("x (1).bin", "x.bin")), "esperava x.bin e x (1).bin, obtive " + nomes(dest));
    }

    // As partes podem chegar por outra ordem: o índice de cada uma decide o lugar
    static void testPartesForaDeOrdem() throws Exception {
        Path orig = Files.createTempDirectory("sd-orig");
        Path f = ficheiro(orig, "y.bin", 600_000);
        List<byte[]> msgs = Attachments.prepare(f);
        check(msgs.size() >= 3, "devia haver o início e várias partes");
        Path dest = Files.createTempDirectory("sd-dest");
        var r = new Attachments.Receiver(dest);
        r.accept("alice", msgs.get(0));
        for (int i = msgs.size() - 1; i >= 1; i--) r.accept("alice", msgs.get(i));
        check(Arrays.equals(Files.readAllBytes(f), Files.readAllBytes(dest.resolve("y.bin"))), "conteúdo diferente");
    }

    // Uma parte alterada faz o anexo ser recusado e não fica nenhum ficheiro (nem o temporário)
    static void testParteAlteradaRecusada() throws Exception {
        Path orig = Files.createTempDirectory("sd-orig");
        Path f = ficheiro(orig, "z.bin", 600_000);
        List<byte[]> msgs = Attachments.prepare(f);
        byte[] parte = msgs.get(2);
        parte[parte.length - 10] ^= 1;
        Path dest = Files.createTempDirectory("sd-dest");
        Asserts.assertThrows(GeneralSecurityException.class,
                () -> entregar(new Attachments.Receiver(dest), msgs), "parte alterada devia ser recusada");
        check(nomes(dest).isEmpty(), "um anexo inválido não devia deixar ficheiros: " + nomes(dest));
    }

    // Se falta uma parte, não se guarda nada
    static void testParteEmFaltaNaoGuardaNada() throws Exception {
        Path orig = Files.createTempDirectory("sd-orig");
        Path f = ficheiro(orig, "w.bin", 600_000);
        List<byte[]> msgs = Attachments.prepare(f);
        Path dest = Files.createTempDirectory("sd-dest");
        String res = entregar(new Attachments.Receiver(dest), msgs.subList(0, msgs.size() - 1));
        check(res != null && res.startsWith("a receber"), "devia só anunciar a receção");
        check(nomes(dest).isEmpty(), "sem todas as partes não devia haver ficheiro: " + nomes(dest));
    }

    // Parte repetida, parte sem início e início repetido são recusados
    static void testMensagensInvalidasRecusadas() throws Exception {
        Path orig = Files.createTempDirectory("sd-orig");
        Path f = ficheiro(orig, "v.bin", 600_000);
        List<byte[]> msgs = Attachments.prepare(f);
        Path dest = Files.createTempDirectory("sd-dest");

        var r1 = new Attachments.Receiver(dest);
        r1.accept("alice", msgs.get(0));
        r1.accept("alice", msgs.get(1));
        Asserts.assertThrows(IllegalArgumentException.class,
                () -> r1.accept("alice", msgs.get(1)), "parte repetida devia ser recusada");

        var r2 = new Attachments.Receiver(dest);
        Asserts.assertThrows(IllegalArgumentException.class,
                () -> r2.accept("alice", msgs.get(1)), "parte sem início devia ser recusada");

        var r3 = new Attachments.Receiver(dest);
        r3.accept("alice", msgs.get(0));
        Asserts.assertThrows(IllegalArgumentException.class,
                () -> r3.accept("alice", msgs.get(0)), "início repetido devia ser recusado");
    }

    // O mesmo id de anexo vindo de outro remetente não se mistura com o primeiro
    static void testRemetentesNaoSeMisturam() throws Exception {
        Path orig = Files.createTempDirectory("sd-orig");
        Path f = ficheiro(orig, "u.bin", 600_000);
        List<byte[]> msgs = Attachments.prepare(f);
        Path dest = Files.createTempDirectory("sd-dest");
        var r = new Attachments.Receiver(dest);
        r.accept("alice", msgs.get(0));
        Asserts.assertThrows(IllegalArgumentException.class,
                () -> r.accept("carol", msgs.get(1)), "parte de outro remetente devia ser recusada");
    }

    // Um nome malicioso (com ../) nunca faz o ficheiro sair da pasta dos anexos
    static void testNomeMaliciosoFicaNaPasta() throws Exception {
        Path base = Files.createTempDirectory("sd-base");
        Path dest = base.resolve("downloads");
        byte[] key = ChunkedEncryptor.newKey();
        ByteArrayOutputStream ct = new ByteArrayOutputStream();
        ChunkedEncryptor.encrypt(new ByteArrayInputStream("ola".getBytes(StandardCharsets.UTF_8)), ct, key);
        byte[] id = new byte[16];
        byte[] inicio = new Codec.Writer().u8(0).u8(1).bytes(id)
                .bytes("../../fora.txt".getBytes(StandardCharsets.UTF_8)).u32(1).bytes(key).toByteArray();
        byte[] parte = new Codec.Writer().u8(0).u8(2).bytes(id).u32(0).bytes(ct.toByteArray()).toByteArray();

        var r = new Attachments.Receiver(dest);
        r.accept("alice", inicio);
        String res = r.accept("alice", parte);
        check(res != null, "o anexo devia ter sido guardado");
        check(Files.exists(dest.resolve("fora.txt")), "devia ficar na pasta dos anexos com o nome limpo");
        check(!Files.exists(base.resolve("fora.txt")), "o ficheiro saiu da pasta dos anexos");
    }

    // Nomes perigosos ficam inofensivos
    static void testNomesSeguros() {
        check(Attachments.safeName("../../etc/passwd").equals("passwd"), "../ devia ser removido");
        check(Attachments.safeName("..\\..\\x.txt").equals("x.txt"), "..\\ devia ser removido");
        check(Attachments.safeName("a/b/c.txt").equals("c.txt"), "só o último componente");
        check(Attachments.safeName("..").equals("anexo"), "'..' não é um nome");
        check(Attachments.safeName(".bashrc").equals("_bashrc"), "sem ponto no início");
        check(Attachments.safeName("CON").equals("_CON"), "nome reservado do Windows");
        check(Attachments.safeName("CON.txt").equals("_CON.txt"), "nome reservado do Windows com extensão");
        check(Attachments.safeName("a:b*c?.txt").equals("a_b_c_.txt"), "caracteres proibidos");
        check(Attachments.safeName("relatório final.pdf").equals("relatório final.pdf"), "letras acentuadas ficam");
        check(Attachments.safeName("x".repeat(300)).length() <= 100, "nome demasiado longo");
        check(Attachments.safeName("   ").equals("anexo"), "nome vazio");
    }

    // Ficheiro maior que o máximo e ficheiro inexistente são recusados antes de cifrar
    static void testLimitesDoEnvio() throws Exception {
        Path orig = Files.createTempDirectory("sd-orig");
        Path grande = orig.resolve("grande.bin");
        Files.write(grande, new byte[9 * 1024 * 1024]);
        Asserts.assertThrows(IllegalArgumentException.class,
                () -> Attachments.prepare(grande), "ficheiro de 9 MiB devia ser recusado");
        Asserts.assertThrows(NoSuchFileException.class,
                () -> Attachments.prepare(orig.resolve("nao-existe.bin")), "ficheiro inexistente devia ser recusado");
    }
}