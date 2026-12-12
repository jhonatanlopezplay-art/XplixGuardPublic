package xplix.adrian.core.net;

import javax.crypto.SecretKey;

/**
 * Sesión criptográfica efímera negociada con el Worker vía Protocolo v2
 * (Challenge-Response + PoW + HMAC sin pack_token en red + ECDH P-256 + HKDF-SHA256).
 * Vive únicamente en memoria RAM.
 */
public record GuardSession(
        String apiBase,
        String sessionId,
        String sessionToken,
        String instanceId,
        SecretKey aesKey,
        long expiresAtEpochSec,
        String clientSha256,
        String deviceHash
) {}
