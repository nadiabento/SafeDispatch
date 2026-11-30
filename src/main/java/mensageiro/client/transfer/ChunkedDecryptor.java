package mensageiro.client.transfer;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PushbackInputStream;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.Arrays;

import static mensageiro.client.transfer.ChunkedEncryptor.*;

/**
 * Decifra um anexo cifrado por ChunkedEncryptor, bloco a bloco (Módulo B).
 *
 * Cada bloco é verificado ANTES de ser escrito. Qualquer problema lança GeneralSecurityException:
 *   - bloco alterado            -> a tag GCM falha;
 *   - blocos trocados de ordem  -> o nonce (contador) não bate e a tag falha;
 *   - bloco removido ou ficheiro cortado -> o último bloco lido não foi cifrado como "último" e a tag falha;
 *   - lixo ou blocos a mais no fim       -> o bloco que devia ser o último não o é e a tag falha.
 *
 * ATENÇÃO: os blocos anteriores a um erro já foram escritos em "out" (cada um foi autenticado, mas o
 * ficheiro pode estar incompleto). Quem chama deve escrever para um ficheiro temporário e APAGÁ-LO
 * se for lançada uma exceção, só o renomeando para o nome final se tudo correr bem.
 */
public final class ChunkedDecryptor {

    private ChunkedDecryptor() {}

    public static void decrypt(InputStream rawIn, OutputStream out, byte[] key)
            throws IOException, GeneralSecurityException {
        if (key == null || key.length != KEY_LEN) throw new GeneralSecurityException("chave inválida");

        try {
            // Lemos 1 byte à frente para saber se o bloco actual é o último (fim do ficheiro a seguir).
            PushbackInputStream in = new PushbackInputStream(rawIn, 1);
            DataInputStream d = new DataInputStream(in);

            // 1) cabeçalho: verificar tudo antes de alocar ou decifrar
            byte[] header = new byte[HEADER_LEN];
            d.readFully(header);
            ByteBuffer h = ByteBuffer.wrap(header);
            byte[] magic = new byte[MAGIC.length];
            h.get(magic);
            if (!Arrays.equals(magic, MAGIC)) throw new GeneralSecurityException("não é um anexo SafeDispatch");
            if ((h.get() & 0xFF) != VERSION) throw new GeneralSecurityException("versão não suportada");
            int chunkSize = h.getInt();
            if (chunkSize < 1 || chunkSize > MAX_CHUNK) throw new GeneralSecurityException("tamanho de bloco inválido");
            byte[] prefix = new byte[PREFIX_LEN];
            h.get(prefix);

            SecretKeySpec k = new SecretKeySpec(key, "AES");

            // 2) blocos
            long counter = 0;
            while (true) {
                int ctLen = d.readInt();
                // o tamanho vem do ficheiro: validar ANTES de alocar
                if (ctLen < TAG_LEN || ctLen > chunkSize + TAG_LEN) {
                    throw new GeneralSecurityException("bloco inválido");
                }
                byte[] ct = new byte[ctLen];
                d.readFully(ct);

                int peek = in.read();
                boolean last = (peek == -1);
                if (!last) {
                    in.unread(peek);
                    // só o último bloco pode ser mais curto
                    if (ctLen != chunkSize + TAG_LEN) throw new GeneralSecurityException("bloco inválido");
                }

                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE, k, new GCMParameterSpec(TAG_LEN * 8, nonce(prefix, counter)));
                c.updateAAD(aad(header, last));
                byte[] pt = c.doFinal(ct);      // lança AEADBadTagException se algo não bater
                out.write(pt);

                if (last) break;
                counter++;
            }
            out.flush();

        } catch (EOFException e) {
            // acabou a meio do cabeçalho ou de um bloco
            throw new GeneralSecurityException("anexo truncado");
        }
    }
}