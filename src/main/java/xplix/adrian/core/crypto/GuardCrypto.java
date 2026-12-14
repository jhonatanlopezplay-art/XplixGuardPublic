package xplix.adrian.core.crypto;

import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

public final class GuardCrypto {
    private static final String EC_CURVE = "secp256r1";
    private static final String HMAC_SHA256 = "HmacSHA256";
    private static final int AES_KEY_BYTES = 32; // AES-256

    private GuardCrypto() {}

    public static KeyPair generateEcdhKeyPair() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec(EC_CURVE));
        return kpg.generateKeyPair();
    }

    public static String encodePublicKeyBase64(PublicKey key) {
        return Base64.getEncoder().encodeToString(key.getEncoded());
    }

    public static SecretKey deriveSessionAesKey(
            PrivateKey clientPrivateKey,
            String serverPublicKeySpkiB64,
            String sessionSaltB64,
            String instanceId,
            String sessionId
    ) throws GeneralSecurityException {
        byte[] serverPubDer = Base64.getDecoder().decode(serverPublicKeySpkiB64.trim());
        byte[] salt = Base64.getDecoder().decode(sessionSaltB64.trim());
        byte[] sharedSecret = null;
        byte[] derived = null;
        try {
            PublicKey serverPub = KeyFactory.getInstance("EC")
                    .generatePublic(new X509EncodedKeySpec(serverPubDer));

            KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
            agreement.init(clientPrivateKey);
            agreement.doPhase(serverPub, true);
            sharedSecret = agreement.generateSecret();
            if (sharedSecret.length < 32) {
                byte[] padded = new byte[32];
                System.arraycopy(sharedSecret, 0, padded, 32 - sharedSecret.length, sharedSecret.length);
                wipe(sharedSecret);
                sharedSecret = padded;
            }

            byte[] info = ("XplixGuard-v1:" + instanceId + ":" + sessionId).getBytes(StandardCharsets.UTF_8);
            derived = hkdfSha256(sharedSecret, salt, info, AES_KEY_BYTES);
            return new SecretKeySpec(derived, "AES");
        } finally {
            wipe(sharedSecret, derived, salt, serverPubDer);
        }
    }

    public static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int length) throws GeneralSecurityException {
        if (length <= 0 || length > 255 * 32) {
            throw new IllegalArgumentException("Longitud HKDF inválida: " + length);
        }

        byte[] effectiveSalt = (salt == null || salt.length == 0) ? new byte[32] : salt;
        byte[] prk = hmacSha256(effectiveSalt, ikm);
        byte[] okm = new byte[length];
        byte[] t = new byte[0];
        try {
            int offset = 0;
            int counter = 1;
            while (offset < length) {
                Mac mac = Mac.getInstance(HMAC_SHA256);
                mac.init(new SecretKeySpec(prk, HMAC_SHA256));
                if (t.length > 0) {
                    mac.update(t);
                }
                if (info != null && info.length > 0) {
                    mac.update(info);
                }
                mac.update((byte) counter);
                byte[] nextT = mac.doFinal();
                wipe(t);
                t = nextT;

                int copyLen = Math.min(t.length, length - offset);
                System.arraycopy(t, 0, okm, offset, copyLen);
                offset += copyLen;
                counter++;
            }
            return okm;
        } finally {
            wipe(prk, t);
        }
    }

    private static byte[] hmacSha256(byte[] key, byte[] data) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(HMAC_SHA256);
        mac.init(new SecretKeySpec(key, HMAC_SHA256));
        return mac.doFinal(data);
    }

    public static boolean verifyEd25519(String publicKeySpkiB64, byte[] message, String signatureB64) {
        if (publicKeySpkiB64 == null || signatureB64 == null || message == null) {
            return false;
        }
        try {
            byte[] pubDer = Base64.getDecoder().decode(publicKeySpkiB64.trim());
            byte[] sigBytes = Base64.getDecoder().decode(signatureB64.trim());
            PublicKey pub = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(pubDer));
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(pub);
            sig.update(message);
            return sig.verify(sigBytes);
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            return false;
        }
    }

    public static byte[] sha256Bytes(byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return digest.digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 no disponible en esta JVM", e);
        }
    }

    public static String sha256Hex(byte[] data) {
        return HexFormat.of().formatHex(sha256Bytes(data));
    }

    public static String hmacSha256Hex(byte[] key, byte[] data) throws GeneralSecurityException {
        return HexFormat.of().formatHex(hmacSha256(key, data));
    }

    public static String hmacSha256Hex(String keyUtf8, String dataUtf8) throws GeneralSecurityException {
        byte[] keyBytes = keyUtf8.getBytes(StandardCharsets.UTF_8);
        byte[] msgBytes = dataUtf8.getBytes(StandardCharsets.UTF_8);
        try {
            return hmacSha256Hex(keyBytes, msgBytes);
        } finally {
            wipe(keyBytes, msgBytes);
        }
    }

    public static String hmacSha256Hex(SecretKey key, String dataUtf8) throws GeneralSecurityException {
        byte[] keyBytes = key.getEncoded();
        byte[] msgBytes = dataUtf8.getBytes(StandardCharsets.UTF_8);
        try {
            return hmacSha256Hex(keyBytes, msgBytes);
        } finally {
            wipe(keyBytes, msgBytes);
        }
    }

    public static String sha512Hex(byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-512");
            return HexFormat.of().formatHex(digest.digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 no disponible en esta JVM", e);
        }
    }

    public static boolean constantTimeEqualsIgnoreCase(String expectedHex, String actualHex) {
        if (expectedHex == null || actualHex == null) return false;
        byte[] a = expectedHex.toLowerCase().getBytes(StandardCharsets.US_ASCII);
        byte[] b = actualHex.toLowerCase().getBytes(StandardCharsets.US_ASCII);
        return MessageDigest.isEqual(a, b);
    }

    public static void wipe(byte[]... buffers) {
        if (buffers == null) return;
        for (byte[] buf : buffers) {
            if (buf != null) {
                Arrays.fill(buf, (byte) 0);
            }
        }
    }
}
