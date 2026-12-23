package xplix.adrian.core.net;

import javax.crypto.SecretKey;

public record GuardSession(
        String apiBase,
        String sessionId,
        String sessionToken,
        String instanceId,
        SecretKey aesKey,
        long expiresAtEpochSec,
        String clientSha256,
        String deviceHash,
        String loader,
        String mcVersion
) {}
