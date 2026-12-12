package xplix.adrian.adapter.fabric;

import net.fabricmc.api.EnvType;
import net.fabricmc.fabric.api.networking.v1.PacketByteBufs;
import net.fabricmc.fabric.api.networking.v1.ServerLoginConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerLoginNetworking;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.network.PacketByteBuf;
import net.minecraft.server.network.ServerLoginNetworkHandler;
import net.minecraft.text.Text;
import net.minecraft.util.Identifier;
import xplix.adrian.core.logging.GuardLog;
import xplix.adrian.core.net.GuardApiClient;
import xplix.adrian.core.server.ServerGuardConfig;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Verificación criptográfica lado servidor de Minecraft (Fabric 1.21.1 — CAPA B).
 *
 * Al conectarse un jugador en fase de Login (antes de entrar al mundo), el servidor envía
 * un nonce único de 32 bytes por {@link #AUTH_CHANNEL}. El cliente responde con un HMAC-SHA256
 * firmado con su clave efímera ECDH de sesión, y el servidor valida esa prueba contra
 * {@code POST /api/v2/verify-login} en el Worker de forma asíncrona (sin bloquear el hilo principal).
 */
public final class XplixGuardFabricServer {
    public static final Identifier AUTH_CHANNEL = Identifier.of("xplixguard", "auth_v1");

    private static final SecureRandom RNG = new SecureRandom();
    private static final Map<ServerLoginNetworkHandler, String> PENDING_NONCES = new ConcurrentHashMap<>();
    private static final AtomicInteger VERIFY_THREAD_ID = new AtomicInteger(1);
    private static final ExecutorService VERIFY_POOL = Executors.newFixedThreadPool(4, r -> {
        Thread t = new Thread(r, "xplixguard-server-verify-" + VERIFY_THREAD_ID.getAndIncrement());
        t.setDaemon(true);
        return t;
    });

    private XplixGuardFabricServer() {}

    public static void register() {
        if (FabricLoader.getInstance().getEnvironmentType() != EnvType.SERVER) {
            return;
        }

        Optional<ServerGuardConfig> configOpt = ServerGuardConfig.loadOrCreateTemplate(
                FabricLoader.getInstance().getConfigDir()
        );
        if (configOpt.isEmpty()) {
            GuardLog.info("Verificación lado servidor desactivada (editar config/xplixguard-server.json para activarla).");
            return;
        }

        ServerGuardConfig config = configOpt.get();
        GuardLog.info("Verificación criptográfica lado servidor ACTIVADA (canal " + AUTH_CHANNEL + ").");

        ServerLoginConnectionEvents.QUERY_START.register((handler, server, sender, synchronizer) -> {
            byte[] nonceBytes = new byte[32];
            RNG.nextBytes(nonceBytes);
            String loginNonce = Base64.getEncoder().encodeToString(nonceBytes);
            PENDING_NONCES.put(handler, loginNonce);

            PacketByteBuf buf = PacketByteBufs.create();
            buf.writeString(loginNonce, 128);
            sender.sendPacket(AUTH_CHANNEL, buf);
        });

        ServerLoginConnectionEvents.DISCONNECT.register((handler, server) -> PENDING_NONCES.remove(handler));

        ServerLoginNetworking.registerGlobalReceiver(AUTH_CHANNEL, (server, handler, understood, buf, synchronizer, responseSender) -> {
            String expectedNonce = PENDING_NONCES.remove(handler);
            if (!understood || expectedNonce == null) {
                handler.disconnect(Text.literal(config.kickMessage()));
                return;
            }

            final String sessionId;
            final String clientSha256;
            final String modsFingerprint;
            final String proof;
            try {
                sessionId = buf.readString(128);
                clientSha256 = buf.readString(128);
                modsFingerprint = buf.readString(128);
                proof = buf.readString(128);
            } catch (Exception e) {
                handler.disconnect(Text.literal("Respuesta de verificación XplixGuard malformada."));
                return;
            }

            if (sessionId.isBlank() || clientSha256.isBlank() || modsFingerprint.isBlank() || proof.isBlank()) {
                handler.disconnect(Text.literal(config.kickMessage()));
                return;
            }

            String playerInfo = handler.getConnectionInfo();
            CompletableFuture<Void> verifyFuture = CompletableFuture.runAsync(() -> {
                GuardApiClient.ServerLoginVerifyResult result = GuardApiClient.verifyServerLogin(
                        config,
                        sessionId,
                        expectedNonce,
                        clientSha256,
                        modsFingerprint,
                        proof,
                        playerInfo
                );
                if (!result.valid()) {
                    String reason = (result.reason() != null && !result.reason().isBlank())
                            ? result.reason()
                            : config.kickMessage();
                    GuardLog.warn("Conexión rechazada en login (" + playerInfo + "): " + reason);
                    server.execute(() -> handler.disconnect(Text.literal(reason)));
                } else {
                    GuardLog.debug("Jugador verificado criptográficamente en login (" + playerInfo + ").");
                }
            }, VERIFY_POOL);

            synchronizer.waitFor(verifyFuture);
        });
    }
}
