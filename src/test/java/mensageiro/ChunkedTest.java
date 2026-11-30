package mensageiro;

import mensageiro.client.transfer.ChunkedDecryptor;
import mensageiro.client.transfer.ChunkedEncryptor;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Random;

/** Testes da cifra por blocos (Módulo B). Blocos de 16 bytes para haver muitos blocos com pouco texto. */
public final class ChunkedTest {
    private static void check(boolean c, String m) { if (!c) throw new AssertionError(m); }

    private static final int BLOCO = 16;
    private static final int CABECALHO = 17;      // "SDCH" + versão + tamanho do bloco + prefixo do nonce
    private static final int POR_BLOCO = 4 + BLOCO + 16;   // u32 comprimento + bloco cifrado + tag = 36

    private static byte[] dados(int n) {
        byte[] b = new byte[n];
        new Random(42).nextBytes(b);
        return b;
    }

    private static byte[] cifrar(byte[] claro, byte[] chave) throws Exception {
        var out = new ByteArrayOutputStream();
        ChunkedEncryptor.encrypt(new ByteArrayInputStream(claro), out, chave, BLOCO);
        return out.toByteArray();
    }

    private static byte[] decifrar(byte[] cifrado, byte[] chave) throws Exception {
        var out = new ByteArrayOutputStream();
        ChunkedDecryptor.decrypt(new ByteArrayInputStream(cifrado), out, chave);
        return out.toByteArray();
    }

    /** O anexo tem de ser recusado com GeneralSecurityException. */
    private static void recusa(byte[] cifrado, byte[] chave, String msg) throws Exception {
        try {
            decifrar(cifrado, chave);
        } catch (GeneralSecurityException e) {
            return;
        }
        throw new AssertionError(msg);
    }

    // Ida e volta com vários tamanhos: vazio, 1 byte, quase um bloco, exatamente 1, mais de 1, vários blocos
    static void testIdaEVolta() throws Exception {
        byte[] chave = ChunkedEncryptor.newKey();
        for (int n : new int[]{0, 1, 15, 16, 17, 32, 100, 4096}) {
            byte[] claro = dados(n);
            check(Arrays.equals(claro, decifrar(cifrar(claro, chave), chave)), "ida e volta falhou com " + n + " bytes");
        }
    }

    // O mesmo ficheiro cifrado duas vezes dá resultados diferentes (prefixo do nonce aleatório)
    static void testCifrasDiferentes() throws Exception {
        byte[] chave = ChunkedEncryptor.newKey();
        byte[] claro = dados(100);
        check(!Arrays.equals(cifrar(claro, chave), cifrar(claro, chave)), "duas cifras iguais");
    }

    // Chave errada é recusada
    static void testChaveErradaRecusada() throws Exception {
        byte[] cifrado = cifrar(dados(100), ChunkedEncryptor.newKey());
        recusa(cifrado, ChunkedEncryptor.newKey(), "chave errada devia ser recusada");
    }

    // Alterar um byte dentro de um bloco é detetado
    static void testBlocoAlteradoRecusado() throws Exception {
        byte[] chave = ChunkedEncryptor.newKey();
        byte[] cifrado = cifrar(dados(100), chave);
        cifrado[CABECALHO + 2 * POR_BLOCO + 4 + 3] ^= 1;
        recusa(cifrado, chave, "bloco alterado devia ser recusado");
    }

    // Trocar dois blocos de ordem é detetado (o nonce depende da posição)
    static void testBlocosTrocadosRecusados() throws Exception {
        byte[] chave = ChunkedEncryptor.newKey();
        byte[] cifrado = cifrar(dados(100), chave);
        byte[] copia = cifrado.clone();
        int a = CABECALHO + 1 * POR_BLOCO, b = CABECALHO + 2 * POR_BLOCO;
        System.arraycopy(cifrado, b, copia, a, POR_BLOCO);
        System.arraycopy(cifrado, a, copia, b, POR_BLOCO);
        recusa(copia, chave, "blocos trocados deviam ser recusados");
    }

    // Remover um bloco do meio é detetado
    static void testBlocoRemovidoRecusado() throws Exception {
        byte[] chave = ChunkedEncryptor.newKey();
        byte[] cifrado = cifrar(dados(100), chave);
        int a = CABECALHO + 2 * POR_BLOCO;
        byte[] copia = new byte[cifrado.length - POR_BLOCO];
        System.arraycopy(cifrado, 0, copia, 0, a);
        System.arraycopy(cifrado, a + POR_BLOCO, copia, a, cifrado.length - a - POR_BLOCO);
        recusa(copia, chave, "bloco removido devia ser recusado");
    }

    // Cortar o ficheiro (num limite de bloco, ou a meio de um bloco) é detetado
    static void testFicheiroCortadoRecusado() throws Exception {
        byte[] chave = ChunkedEncryptor.newKey();
        byte[] cifrado = cifrar(dados(100), chave);
        recusa(Arrays.copyOf(cifrado, CABECALHO + 3 * POR_BLOCO), chave, "cortado num limite de bloco");
        recusa(Arrays.copyOf(cifrado, cifrado.length - 5), chave, "cortado a meio de um bloco");
        recusa(Arrays.copyOf(cifrado, 5), chave, "cortado no cabeçalho");
    }

    // Bytes a mais no fim são detetados (tanto com último bloco cheio como incompleto)
    static void testLixoNoFimRecusado() throws Exception {
        byte[] chave = ChunkedEncryptor.newKey();
        for (int n : new int[]{96, 100}) {
            byte[] cifrado = cifrar(dados(n), chave);
            byte[] com = Arrays.copyOf(cifrado, cifrado.length + 1);
            recusa(com, chave, "lixo no fim devia ser recusado com " + n + " bytes");
        }
    }

    // Cabeçalho inválido (não é um anexo nosso) é recusado
    static void testCabecalhoInvalidoRecusado() throws Exception {
        byte[] chave = ChunkedEncryptor.newKey();
        byte[] cifrado = cifrar(dados(100), chave);
        cifrado[0] ^= 1;
        recusa(cifrado, chave, "cabeçalho inválido devia ser recusado");
    }
}