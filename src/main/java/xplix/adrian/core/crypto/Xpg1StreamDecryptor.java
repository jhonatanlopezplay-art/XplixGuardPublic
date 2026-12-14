package xplix.adrian.core.crypto;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

public final class Xpg1StreamDecryptor {
    private static final byte[] MAGIC = new byte[]{0x58, 0x50, 0x47, 0x31}; // "XPG1"
    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_TAG_BYTES = 16;
    private static final int MAX_CHUNK_SIZE = 16 * 1024 * 1024; // 16 MiB
    private static final int MAX_TOTAL_DECRYPTED_BYTES = 256 * 1024 * 1024; // 256 MiB

    private Xpg1StreamDecryptor() {}

    public static byte[] decrypt(
            InputStream input,
            SecretKey aesKey,
            String instanceId,
            String sessionId,
            String modId
    ) throws IOException, GeneralSecurityException {
        DataInputStream din = new DataInputStream(input);

        byte[] magic = new byte[4];
        try {
            din.readFully(magic);
        } catch (EOFException eof) {
            throw new EOFException("Respuesta XPG1 vacía o cortada al leer cabecera.");
        }
        for (int i = 0; i < 4; i++) {
            if (magic[i] != MAGIC[i]) {
                throw new GeneralSecurityException("Cabecera XPG1 inválida (magic no coincide).");
            }
        }

        int chunkSize = din.readInt();
        if (chunkSize <= 0 || chunkSize > MAX_CHUNK_SIZE) {
            throw new GeneralSecurityException("Tamaño de bloque XPG1 fuera de rango: " + chunkSize);
        }

        byte[] baseNonce = new byte[12];
        din.readFully(baseNonce);

        int headerFlags = din.readInt();
        if (headerFlags != 0) {
            throw new GeneralSecurityException("Flags de cabecera XPG1 no soportados: " + headerFlags);
        }

        ByteArrayOutputStream output = new ByteArrayOutputStream(Math.min(chunkSize, 64 * 1024));
        int chunkIndex = 0;
        long totalBytes = 0;
        boolean sawFinal = false;

        try {
            while (!sawFinal) {
                int encryptedLen;
                try {
                    encryptedLen = din.readInt();
                } catch (EOFException eof) {
                    throw new EOFException("Flujo XPG1 truncado antes del bloque final (bloque #" + chunkIndex + ").");
                }

                if (encryptedLen <= GCM_TAG_BYTES || encryptedLen > chunkSize + GCM_TAG_BYTES) {
                    throw new GeneralSecurityException("Longitud de bloque XPG1 inválida en bloque #" + chunkIndex + ": " + encryptedLen);
                }

                int chunkFlags;
                try {
                    chunkFlags = din.readUnsignedByte();
                } catch (EOFException eof) {
                    throw new EOFException("Flujo XPG1 truncado al leer flag del bloque #" + chunkIndex + ".");
                }
                if (chunkFlags != 0x00 && chunkFlags != 0x01) {
                    throw new GeneralSecurityException("Flag de bloque XPG1 inválido en bloque #" + chunkIndex + ": " + chunkFlags);
                }
                boolean isFinal = (chunkFlags == 0x01);

                byte[] encryptedChunk = new byte[encryptedLen];
                try {
                    din.readFully(encryptedChunk);
                } catch (EOFException eof) {
                    throw new EOFException("Flujo XPG1 truncado dentro del bloque #" + chunkIndex + ".");
                }

                byte[] nonce = buildChunkNonce(baseNonce, chunkIndex);
                byte[] aad = buildChunkAad(instanceId, sessionId, modId, chunkIndex, isFinal);
                byte[] plainChunk = null;
                try {
                    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                    cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, nonce));
                    cipher.updateAAD(aad);
                    plainChunk = cipher.doFinal(encryptedChunk);

                    totalBytes += plainChunk.length;
                    if (totalBytes > MAX_TOTAL_DECRYPTED_BYTES) {
                        throw new GeneralSecurityException("Mod descifrado excede el límite máximo permitido.");
                    }

                    output.write(plainChunk);
                } catch (AEADBadTagException tagEx) {
                    throw new AEADBadTagException("Etiqueta GCM inválida en bloque #" + chunkIndex + ".");
                } finally {
                    GuardCrypto.wipe(encryptedChunk, nonce, plainChunk);
                }

                chunkIndex++;
                sawFinal = isFinal;
            }

            if (din.read() != -1) {
                throw new GeneralSecurityException("Datos inesperados después del bloque final XPG1.");
            }

            return output.toByteArray();
        } finally {
            GuardCrypto.wipe(baseNonce);
        }
    }

    private static byte[] buildChunkNonce(byte[] baseNonce, int chunkIndex) {
        byte[] nonce = baseNonce.clone();
        nonce[8] ^= (byte) ((chunkIndex >>> 24) & 0xff);
        nonce[9] ^= (byte) ((chunkIndex >>> 16) & 0xff);
        nonce[10] ^= (byte) ((chunkIndex >>> 8) & 0xff);
        nonce[11] ^= (byte) (chunkIndex & 0xff);
        return nonce;
    }

    private static byte[] buildChunkAad(
            String instanceId,
            String sessionId,
            String modId,
            int chunkIndex,
            boolean isFinal
    ) {
        String aadStr = "xpg1:" + instanceId + ":" + sessionId + ":" + modId + ":"
                + Integer.toUnsignedString(chunkIndex) + ":" + (isFinal ? "1" : "0");
        return aadStr.getBytes(StandardCharsets.UTF_8);
    }
}
