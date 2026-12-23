package xplix.adrian.core.net;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import xplix.adrian.core.config.PackSyncConfig;
import xplix.adrian.core.crypto.GuardCrypto;
import xplix.adrian.core.crypto.Xpg1StreamDecryptor;
import xplix.adrian.core.logging.GuardLog;
import xplix.adrian.core.security.RuntimeGuard;
import xplix.adrian.core.server.ServerGuardConfig;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class GuardApiClient {
    private static final int PROTOCOL_VERSION = 2;
    private static final long MAX_MANIFEST_CLOCK_SKEW_SECONDS = 15 * 60;
    private static final Gson GSON = new Gson();

    private static final HttpClient AUTH_HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(12))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    private static final HttpClient PUBLIC_HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(12))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();

    private GuardApiClient() {}

    public static GuardSession handshake(
            PackSyncConfig config,
            String loader,
            String mcVersion,
            String deviceHash,
            String clientSha256
    ) throws GuardApiException {
        try {
            JsonObject chReqBody = new JsonObject();
            chReqBody.addProperty("pack_code", config.packCode());

            HttpRequest chReq = HttpRequest.newBuilder()
                    .uri(URI.create(config.apiBase() + "/api/v2/challenge"))
                    .timeout(Duration.ofSeconds(15))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(GSON.toJson(chReqBody), StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> chRes = AUTH_HTTP.send(chReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int chCode = chRes.statusCode();
            if (chCode == 404 || chCode == 403) {
                throw new GuardApiException(true, "Esta instancia no está autorizada (HTTP " + chCode + "). Reinstalá desde el launcher.");
            }
            if (chCode != 200) {
                throw new GuardApiException(false, "El servidor respondió HTTP " + chCode + " al solicitar el desafío.");
            }

            JsonObject chJson = GSON.fromJson(chRes.body(), JsonObject.class);
            if (chJson == null
                    || !hasString(chJson, "challenge_id")
                    || !hasString(chJson, "challenge_token")
                    || !hasString(chJson, "instance_id")
                    || !hasString(chJson, "nonce")
                    || !chJson.has("difficulty")
                    || !chJson.has("expires_at")) {
                throw new GuardApiException(true, "Desafío v2 malformado del servidor.");
            }

            String challengeId = chJson.get("challenge_id").getAsString();
            String challengeToken = chJson.get("challenge_token").getAsString();
            String challengeInstanceId = chJson.get("instance_id").getAsString();
            String nonce = chJson.get("nonce").getAsString();
            int difficulty = chJson.get("difficulty").getAsInt();
            long challengeExpiresAt = chJson.get("expires_at").getAsLong();

            if (!config.packCode().equals(challengeInstanceId)) {
                throw new GuardApiException(true, "El desafío recibido no corresponde a esta instancia.");
            }

            if (config.hasSigningPublicKey()) {
                if (!hasString(chJson, "signature")) {
                    throw new GuardApiException(true, "El servidor no firmó el desafío (Ed25519 requerida).");
                }
                String canonicalCh = "challenge:v2:" + challengeId + ":" + challengeInstanceId + ":"
                        + nonce + ":" + difficulty + ":" + challengeExpiresAt;
                boolean ok = GuardCrypto.verifyEd25519(
                        config.signingPublicKey(),
                        canonicalCh.getBytes(StandardCharsets.UTF_8),
                        chJson.get("signature").getAsString()
                );
                if (!ok) {
                    throw new GuardApiException(true, "Firma Ed25519 del desafío inválida.");
                }
            }

            long powNonce = RuntimeGuard.solveProofOfWork(nonce, difficulty);
            KeyPair clientKeyPair = GuardCrypto.generateEcdhKeyPair();
            String clientPubB64 = GuardCrypto.encodePublicKeyBase64(clientKeyPair.getPublic());

            String proofInput = "xpg-v2:" + challengeId + ":" + nonce + ":" + clientPubB64
                    + ":" + deviceHash + ":" + clientSha256 + ":" + powNonce;
            String clientProof = GuardCrypto.hmacSha256Hex(config.packToken(), proofInput);

            JsonObject body = new JsonObject();
            body.addProperty("pack_code", config.packCode());
            body.addProperty("challenge_token", challengeToken);
            body.addProperty("pow_nonce", powNonce);
            body.addProperty("client_pub", clientPubB64);
            body.addProperty("device_hash", deviceHash);
            body.addProperty("client_sha256", clientSha256);
            body.addProperty("client_proof", clientProof);
            body.addProperty("protocol", PROTOCOL_VERSION);
            body.addProperty("loader", loader);
            body.addProperty("mc_version", mcVersion);
            String cliUser = RuntimeGuard.resolveCommandLinePlayerName();
            if (cliUser != null) body.addProperty("player_name", cliUser);
            String cliUuid = RuntimeGuard.resolveCommandLinePlayerUuid();
            if (cliUuid != null) body.addProperty("player_uuid", cliUuid);

            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(config.apiBase() + "/api/v2/handshake"))
                    .timeout(Duration.ofSeconds(15))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(GSON.toJson(body), StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> res = AUTH_HTTP.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = res.statusCode();
            if (code == 401 || code == 403 || code == 404) {
                String serverErr = extractServerError(res.body());
                throw new GuardApiException(true, serverErr != null ? serverErr : "Acceso denegado (HTTP " + code + ").");
            }
            if (code == 410) {
                throw new GuardApiException(true, "Tu versión de XplixGuard está desactualizada. Actualizá el mod para continuar.");
            }
            if (code != 200) {
                throw new GuardApiException(false, "El servidor respondió HTTP " + code + " durante el handshake.");
            }

            JsonObject json = GSON.fromJson(res.body(), JsonObject.class);
            if (json == null
                    || !hasString(json, "session_id")
                    || !hasString(json, "session_token")
                    || !hasString(json, "instance_id")
                    || !hasString(json, "server_pub")
                    || !hasString(json, "session_salt")
                    || !json.has("expires_at")) {
                throw new GuardApiException(true, "Respuesta de handshake v2 incompleta del servidor.");
            }

            String sessionId = json.get("session_id").getAsString();
            String sessionToken = json.get("session_token").getAsString();
            String instanceId = json.get("instance_id").getAsString();
            String serverPub = json.get("server_pub").getAsString();
            String sessionSalt = json.get("session_salt").getAsString();
            long expiresAt = json.get("expires_at").getAsLong();

            if (!instanceId.equals(config.packCode())) {
                throw new GuardApiException(true, "El servidor devolvió un instance_id que no coincide con la configuración.");
            }

            if (config.hasSigningPublicKey()) {
                if (!hasString(json, "signature")) {
                    throw new GuardApiException(true, "El servidor no firmó el handshake (Ed25519 requerida).");
                }
                String canonical = "handshake:v2:" + sessionId + ":" + instanceId + ":"
                        + serverPub + ":" + sessionSalt + ":" + expiresAt + ":" + challengeId;
                boolean valid = GuardCrypto.verifyEd25519(
                        config.signingPublicKey(),
                        canonical.getBytes(StandardCharsets.UTF_8),
                        json.get("signature").getAsString()
                );
                if (!valid) {
                    throw new GuardApiException(true, "Firma criptográfica Ed25519 del handshake inválida.");
                }
            } else {
                GuardLog.warn("pack-sync.json no incluye signing_public_key; se omite verificación Ed25519.");
            }

            SecretKey aesKey = GuardCrypto.deriveSessionAesKey(
                    clientKeyPair.getPrivate(),
                    serverPub,
                    sessionSalt,
                    instanceId,
                    sessionId
            );

            return new GuardSession(
                    config.apiBase(),
                    sessionId,
                    sessionToken,
                    instanceId,
                    aesKey,
                    expiresAt,
                    clientSha256,
                    deviceHash,
                    loader,
                    mcVersion
            );
        } catch (GuardApiException e) {
            throw e;
        } catch (GeneralSecurityException e) {
            throw new GuardApiException(true, "Error criptográfico durante el handshake.", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new GuardApiException(false, "Handshake interrumpido.", e);
        } catch (Exception e) {
            throw new GuardApiException(false, "No se pudo conectar con el servidor de XplixGuard.", e);
        }
    }

    public static GuardManifest fetchManifest(
            PackSyncConfig config,
            GuardSession session
    ) throws GuardApiException {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(session.apiBase() + "/api/v2/manifest"))
                    .timeout(Duration.ofSeconds(15))
                    .header("X-Xplix-Session", session.sessionToken())
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build();

            HttpResponse<String> res = AUTH_HTTP.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = res.statusCode();
            if (code == 401 || code == 403 || code == 404) {
                String serverErr = extractServerError(res.body());
                throw new GuardApiException(true, serverErr != null ? serverErr : "Sesión no autorizada (HTTP " + code + ").");
            }
            if (code != 200) {
                throw new GuardApiException(false, "El servidor respondió HTTP " + code + " al obtener el manifest.");
            }

            JsonObject envelope = GSON.fromJson(res.body(), JsonObject.class);
            if (envelope == null || !hasString(envelope, "payload")) {
                throw new GuardApiException(true, "Respuesta de manifest malformada.");
            }

            String payload = envelope.get("payload").getAsString();
            if (config.hasSigningPublicKey()) {
                if (!hasString(envelope, "signature")) {
                    throw new GuardApiException(true, "El manifest no incluye firma Ed25519 requerida.");
                }
                boolean valid = GuardCrypto.verifyEd25519(
                        config.signingPublicKey(),
                        payload.getBytes(StandardCharsets.UTF_8),
                        envelope.get("signature").getAsString()
                );
                if (!valid) {
                    throw new GuardApiException(true, "Firma Ed25519 del manifest inválida.");
                }
            }

            JsonObject obj = GSON.fromJson(payload, JsonObject.class);
            if (obj == null) {
                throw new GuardApiException(true, "Contenido del manifest vacío.");
            }

            String manifestInstanceId = hasString(obj, "instance_id") ? obj.get("instance_id").getAsString() : "";
            String manifestSessionId = hasString(obj, "session_id") ? obj.get("session_id").getAsString() : "";
            if (!session.instanceId().equals(manifestInstanceId) || !session.sessionId().equals(manifestSessionId)) {
                throw new GuardApiException(true, "El manifest no corresponde a la sesión activa (posible ataque de replay).");
            }

            long issuedAt = obj.has("issued_at") ? obj.get("issued_at").getAsLong() : 0L;
            long now = Instant.now().getEpochSecond();
            if (issuedAt <= 0 || Math.abs(now - issuedAt) > MAX_MANIFEST_CLOCK_SKEW_SECONDS) {
                throw new GuardApiException(true, "El manifest expiró o el reloj del sistema está desfasado.");
            }

            boolean enabled = obj.has("enabled") && obj.get("enabled").getAsBoolean();
            boolean strictOnline = !obj.has("strict_online") || obj.get("strict_online").getAsBoolean();
            boolean allowDebug = obj.has("allow_debug") && obj.get("allow_debug").getAsBoolean();
            boolean allowJavaAgents = obj.has("allow_java_agents") && obj.get("allow_java_agents").getAsBoolean();
            String instanceName = hasString(obj, "instance_name") ? obj.get("instance_name").getAsString() : "";
            int heartbeatSeconds = obj.has("heartbeat_seconds")
                    ? Math.max(10, Math.min(300, obj.get("heartbeat_seconds").getAsInt()))
                    : 30;

            List<GuardManifest.ModEntry> mods = new ArrayList<>();
            if (obj.has("mods") && obj.get("mods").isJsonArray()) {
                JsonArray arr = obj.getAsJsonArray("mods");
                for (JsonElement el : arr) {
                    if (!el.isJsonObject()) continue;
                    JsonObject m = el.getAsJsonObject();
                    if (!hasString(m, "id")) continue;
                    String id = m.get("id").getAsString();
                    String name = hasString(m, "name") ? m.get("name").getAsString() : id;
                    boolean required = !m.has("required") || m.get("required").getAsBoolean();
                    boolean isProtected = m.has("protected") && m.get("protected").getAsBoolean();
                    String url = hasString(m, "url") ? m.get("url").getAsString() : null;
                    String sha512 = hasString(m, "sha512") ? m.get("sha512").getAsString() : null;

                    if (!isProtected && url == null) {
                        continue;
                    }
                    mods.add(new GuardManifest.ModEntry(id, name, required, isProtected, url, sha512));
                }
            }

            GuardManifest.ResourcesInfo resources = null;
            if (obj.has("resources") && obj.get("resources").isJsonObject()) {
                JsonObject resObj = obj.getAsJsonObject("resources");
                if (hasString(resObj, "zip_url")) {
                    String zipUrl = resObj.get("zip_url").getAsString();
                    String zipSha = hasString(resObj, "sha256") ? resObj.get("sha256").getAsString() : null;
                    resources = new GuardManifest.ResourcesInfo(zipUrl, zipSha);
                }
            }

            GuardManifest.BrandingInfo branding = GuardManifest.BrandingInfo.defaultBranding(instanceName);
            if (obj.has("branding") && obj.get("branding").isJsonObject()) {
                JsonObject b = obj.getAsJsonObject("branding");
                String bName = hasString(b, "name") ? b.get("name").getAsString() : branding.name();
                String bSub = hasString(b, "subtitle") ? b.get("subtitle").getAsString() : branding.subtitle();
                String bAccent = hasString(b, "accent_color") ? b.get("accent_color").getAsString() : branding.accentColor();
                String bBanner = hasString(b, "banner_url") ? b.get("banner_url").getAsString() : null;
                String bDiscord = hasString(b, "discord_url") ? b.get("discord_url").getAsString() : null;
                branding = new GuardManifest.BrandingInfo(bName, bSub, bAccent, bBanner, bDiscord);
            }

            return new GuardManifest(
                    enabled,
                    strictOnline,
                    allowDebug,
                    allowJavaAgents,
                    manifestInstanceId,
                    instanceName,
                    manifestSessionId,
                    issuedAt,
                    heartbeatSeconds,
                    branding,
                    Collections.unmodifiableList(mods),
                    resources
            );
        } catch (GuardApiException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new GuardApiException(false, "Solicitud de manifest interrumpida.", e);
        } catch (Exception e) {
            throw new GuardApiException(false, "No se pudo descargar el manifest del servidor.", e);
        }
    }

    public static byte[] downloadProtectedModBytes(
            GuardSession session,
            GuardManifest.ModEntry mod
    ) throws GuardApiException {
        byte[] decrypted = null;
        try {
            JsonObject body = new JsonObject();
            body.addProperty("mod_id", mod.id());

            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(session.apiBase() + "/api/v2/mod"))
                    .timeout(Duration.ofSeconds(60))
                    .header("Content-Type", "application/json")
                    .header("X-Xplix-Session", session.sessionToken())
                    .POST(HttpRequest.BodyPublishers.ofString(GSON.toJson(body), StandardCharsets.UTF_8))
                    .build();

            HttpResponse<InputStream> res = AUTH_HTTP.send(req, HttpResponse.BodyHandlers.ofInputStream());
            int code = res.statusCode();
            if (code != 200) {
                try (InputStream errStream = res.body()) {
                    errStream.readAllBytes();
                } catch (IOException ignored) {
                }
                boolean fatal = (code == 401 || code == 403 || code == 404 || code == 429);
                throw new GuardApiException(fatal, "No se pudo descargar el mod protegido (HTTP " + code + ").");
            }

            try (InputStream in = res.body()) {
                decrypted = Xpg1StreamDecryptor.decrypt(
                        in,
                        session.aesKey(),
                        session.instanceId(),
                        session.sessionId(),
                        mod.id()
                );
            }

            String expectedSha = mod.sha512();
            if (expectedSha == null || expectedSha.isBlank()) {
                expectedSha = res.headers().firstValue("X-Xplix-Sha512").orElse(null);
            }
            if (expectedSha != null && !expectedSha.isBlank()) {
                String actualSha = GuardCrypto.sha512Hex(decrypted);
                if (!GuardCrypto.constantTimeEqualsIgnoreCase(expectedSha, actualSha)) {
                    GuardCrypto.wipe(decrypted);
                    throw new GuardApiException(true, "Verificación SHA-512 fallida para un mod protegido (posible manipulación).");
                }
            }

            byte[] result = decrypted;
            decrypted = null;
            return result;
        } catch (GuardApiException e) {
            GuardCrypto.wipe(decrypted);
            throw e;
        } catch (javax.crypto.AEADBadTagException e) {
            GuardCrypto.wipe(decrypted);
            String detail = e.getMessage() != null && !e.getMessage().isBlank() ? e.getMessage() : "autenticación AEAD fallida";
            throw new GuardApiException(true, "Error descifrando mod protegido (" + detail + ").", e);
        } catch (GeneralSecurityException e) {
            GuardCrypto.wipe(decrypted);
            String detail = e.getMessage() != null && !e.getMessage().isBlank() ? e.getMessage() : "formato XPG1 inválido";
            throw new GuardApiException(true, "Error de integridad XPG1: " + detail, e);
        } catch (java.io.EOFException e) {
            GuardCrypto.wipe(decrypted);
            String detail = e.getMessage() != null && !e.getMessage().isBlank() ? e.getMessage() : "flujo interrumpido";
            throw new GuardApiException(false, "La descarga cifrada del mod se cortó antes de terminar (" + detail + ").", e);
        } catch (InterruptedException e) {
            GuardCrypto.wipe(decrypted);
            Thread.currentThread().interrupt();
            throw new GuardApiException(false, "Descarga interrumpida.", e);
        } catch (Exception e) {
            GuardCrypto.wipe(decrypted);
            throw new GuardApiException(false, "Error de red descargando mod protegido.", e);
        }
    }

    public static byte[] downloadPublicModBytes(GuardManifest.ModEntry mod) throws GuardApiException {
        byte[] data = null;
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(mod.url()))
                    .timeout(Duration.ofSeconds(45))
                    .GET()
                    .build();
            HttpResponse<byte[]> res = PUBLIC_HTTP.send(req, HttpResponse.BodyHandlers.ofByteArray());
            if (res.statusCode() != 200) {
                throw new GuardApiException(false, "No se pudo descargar el mod público \"" + mod.name() + "\" (HTTP " + res.statusCode() + ").");
            }
            data = res.body();
            if (mod.sha512() != null && !mod.sha512().isBlank()) {
                String actual = GuardCrypto.sha512Hex(data);
                if (!GuardCrypto.constantTimeEqualsIgnoreCase(mod.sha512(), actual)) {
                    GuardCrypto.wipe(data);
                    throw new GuardApiException(true, "SHA-512 no coincide para el mod público \"" + mod.name() + "\".");
                }
            }
            byte[] result = data;
            data = null;
            return result;
        } catch (GuardApiException e) {
            GuardCrypto.wipe(data);
            throw e;
        } catch (InterruptedException e) {
            GuardCrypto.wipe(data);
            Thread.currentThread().interrupt();
            throw new GuardApiException(false, "Descarga de mod público interrumpida.", e);
        } catch (Exception e) {
            GuardCrypto.wipe(data);
            throw new GuardApiException(false, "Error descargando mod público \"" + mod.name() + "\".", e);
        }
    }

    public static byte[] downloadPublicBytes(String url) throws IOException, InterruptedException {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(45))
                .GET()
                .build();
        HttpResponse<byte[]> res = PUBLIC_HTTP.send(req, HttpResponse.BodyHandlers.ofByteArray());
        if (res.statusCode() != 200) {
            throw new IOException("HTTP " + res.statusCode());
        }
        return res.body();
    }

    public static HeartbeatResult sendHeartbeat(GuardSession session) {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(session.apiBase() + "/api/v2/heartbeat"))
                    .timeout(Duration.ofSeconds(10))
                    .header("X-Xplix-Session", session.sessionToken())
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build();

            HttpResponse<String> res = AUTH_HTTP.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (res.statusCode() == 401 || res.statusCode() == 403) {
                String serverErr = extractServerError(res.body());
                return new HeartbeatResult(true, serverErr != null ? serverErr : "Tu sesión de XplixGuard fue cerrada o expiró.", false);
            }
            if (res.statusCode() != 200) {
                return new HeartbeatResult(false, null, true);
            }
            JsonObject body = GSON.fromJson(res.body(), JsonObject.class);
            if (body != null && hasString(body, "command") && "close_client".equals(body.get("command").getAsString())) {
                String reason = hasString(body, "reason")
                        ? body.get("reason").getAsString()
                        : "Se cerró tu acceso a esta instancia.";
                return new HeartbeatResult(true, reason, false);
            }
            return new HeartbeatResult(false, null, false);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new HeartbeatResult(false, null, true);
        } catch (Exception e) {
            return new HeartbeatResult(false, null, true);
        }
    }

    public static void reportEventSync(
            GuardSession session,
            String level,
            String eventType,
            String message,
            JsonObject details
    ) {
        reportEventSync(
                session,
                level,
                eventType,
                RuntimeGuard.resolveCommandLinePlayerName(),
                RuntimeGuard.resolveCommandLinePlayerUuid(),
                message,
                details
        );
    }

    public static void reportEventSync(
            GuardSession session,
            String level,
            String eventType,
            String playerName,
            String playerUuid,
            String message,
            JsonObject details
    ) {
        if (session == null || message == null || message.isBlank()) {
            return;
        }
        try {
            JsonObject body = new JsonObject();
            body.addProperty("level", level != null ? level : "info");
            body.addProperty("event_type", eventType != null ? eventType : "client_event");
            body.addProperty("message", message.length() > 1000 ? message.substring(0, 1000) : message);

            String resolvedName = (playerName != null && !playerName.isBlank())
                    ? playerName
                    : RuntimeGuard.resolveCommandLinePlayerName();
            String resolvedUuid = (playerUuid != null && !playerUuid.isBlank())
                    ? playerUuid
                    : RuntimeGuard.resolveCommandLinePlayerUuid();

            if (resolvedName != null && !resolvedName.isBlank()) {
                body.addProperty("player_name", resolvedName);
            }
            if (resolvedUuid != null && !resolvedUuid.isBlank()) {
                body.addProperty("player_uuid", resolvedUuid);
            }
            if (session.loader() != null && !session.loader().isBlank()) {
                body.addProperty("loader", session.loader());
            }
            if (session.mcVersion() != null && !session.mcVersion().isBlank()) {
                body.addProperty("mc_version", session.mcVersion());
            }
            if (details != null) {
                body.add("details", details);
            }

            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(session.apiBase() + "/api/v2/log"))
                    .timeout(Duration.ofSeconds(4))
                    .header("Content-Type", "application/json")
                    .header("X-Xplix-Session", session.sessionToken())
                    .POST(HttpRequest.BodyPublishers.ofString(GSON.toJson(body), StandardCharsets.UTF_8))
                    .build();

            AUTH_HTTP.send(req, HttpResponse.BodyHandlers.discarding());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception ignored) {
            // Nunca bloquear o crashear el cliente si el reporte de telemetría falla
        }
    }

    public static void reportEventAsync(
            GuardSession session,
            String level,
            String eventType,
            String playerName,
            String playerUuid,
            String message,
            JsonObject details
    ) {
        if (session == null || message == null || message.isBlank()) {
            return;
        }
        Thread t = new Thread(() -> reportEventSync(
                session, level, eventType, playerName, playerUuid, message, details
        ), "xplixguard-log-report");
        t.setDaemon(true);
        t.start();
    }

    public static ServerLoginVerifyResult verifyServerLogin(
            ServerGuardConfig config,
            String sessionId,
            String loginNonce,
            String clientSha256,
            String modsFingerprint,
            String proof,
            String playerInfo
    ) {
        try {
            JsonObject body = new JsonObject();
            body.addProperty("pack_code", config.packCode());
            body.addProperty("session_id", sessionId);
            body.addProperty("login_nonce", loginNonce);
            body.addProperty("client_sha256", clientSha256);
            body.addProperty("mods_fingerprint", modsFingerprint);
            body.addProperty("proof", proof);
            body.addProperty("player_info", playerInfo);

            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(config.apiBase() + "/api/v2/verify-login"))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + config.packToken())
                    .POST(HttpRequest.BodyPublishers.ofString(GSON.toJson(body), StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> res = AUTH_HTTP.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (res.statusCode() != 200) {
                return new ServerLoginVerifyResult(false, config.kickMessage());
            }

            JsonObject obj = GSON.fromJson(res.body(), JsonObject.class);
            if (obj == null) {
                return new ServerLoginVerifyResult(false, config.kickMessage());
            }
            boolean valid = obj.has("valid") && obj.get("valid").getAsBoolean();
            String reason = hasString(obj, "reason") ? obj.get("reason").getAsString() : config.kickMessage();
            return new ServerLoginVerifyResult(valid, reason);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new ServerLoginVerifyResult(false, "Verificación de XplixGuard interrumpida.");
        } catch (Exception e) {
            return new ServerLoginVerifyResult(false, "No se pudo verificar tu sesión con el servidor de XplixGuard.");
        }
    }

    private static String extractServerError(String responseBody) {
        if (responseBody == null || responseBody.isBlank()) return null;
        try {
            JsonObject obj = GSON.fromJson(responseBody, JsonObject.class);
            if (obj != null && hasString(obj, "error")) {
                return obj.get("error").getAsString();
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static boolean hasString(JsonObject obj, String key) {
        return obj.has(key) && !obj.get(key).isJsonNull() && obj.get(key).isJsonPrimitive();
    }

    public record HeartbeatResult(boolean shouldClose, String reason, boolean networkError) {}

    public record ServerLoginVerifyResult(boolean valid, String reason) {}

    public static final class GuardApiException extends Exception {
        private final boolean fatal;

        public GuardApiException(boolean fatal, String message) {
            super(message);
            this.fatal = fatal;
        }

        public GuardApiException(boolean fatal, String message, Throwable cause) {
            super(message, cause);
            this.fatal = fatal;
        }

        public boolean isFatal() {
            return fatal;
        }
    }
}
