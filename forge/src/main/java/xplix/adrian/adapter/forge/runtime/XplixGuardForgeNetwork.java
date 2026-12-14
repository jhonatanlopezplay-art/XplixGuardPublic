package xplix.adrian.adapter.forge.runtime;

import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.resources.ResourceLocation;
import net.minecraftforge.fml.ModList;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.network.NetworkDirection;
import net.minecraftforge.network.NetworkEvent;
import net.minecraftforge.network.NetworkRegistry;
import net.minecraftforge.network.simple.SimpleChannel;
import org.apache.commons.lang3.tuple.Pair;
import xplix.adrian.core.GuardBootstrap;
import xplix.adrian.core.crypto.GuardCrypto;
import xplix.adrian.core.logging.GuardLog;
import xplix.adrian.core.net.GuardApiClient;
import xplix.adrian.core.net.GuardManifest;
import xplix.adrian.core.net.GuardSession;
import xplix.adrian.core.security.RuntimeGuard;
import xplix.adrian.core.server.ServerGuardConfig;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.IntSupplier;
import java.util.function.Supplier;

public final class XplixGuardForgeNetwork {
    private static final String PROTOCOL_VERSION = "1";
    private static final long NONCE_TTL_MS = 60_000L;
    private static final SecureRandom RNG = new SecureRandom();
    private static final Map<String, Long> ISSUED_NONCES = new ConcurrentHashMap<>();

    private static volatile ServerGuardConfig serverConfig = null;
    private static SimpleChannel channel;

    private XplixGuardForgeNetwork() {}

    public static void initServerConfig() {
        Optional<ServerGuardConfig> cfg = ServerGuardConfig.loadOrCreateTemplate(FMLPaths.CONFIGDIR.get());
        if (cfg.isPresent()) {
            serverConfig = cfg.get();
            GuardLog.info("Verificación criptográfica lado servidor Forge ACTIVADA.");
        } else {
            GuardLog.info("Verificación lado servidor Forge desactivada (editar config/xplixguard-server.json para activarla).");
        }
    }

    public static void register() {
        boolean enforceOnServer = serverConfig != null && serverConfig.enabled();
        channel = NetworkRegistry.ChannelBuilder
                .named(new ResourceLocation("xplixguard", "auth_v1"))
                .networkProtocolVersion(() -> PROTOCOL_VERSION)
                .clientAcceptedVersions(enforceOnServer
                        ? PROTOCOL_VERSION::equals
                        : NetworkRegistry.acceptMissingOr(PROTOCOL_VERSION))
                .serverAcceptedVersions(NetworkRegistry.acceptMissingOr(PROTOCOL_VERSION))
                .simpleChannel();

        channel.messageBuilder(LoginChallengePacket.class, 0, NetworkDirection.LOGIN_TO_CLIENT)
                .loginIndex(LoginChallengePacket::getLoginIndex, LoginChallengePacket::setLoginIndex)
                .encoder(LoginChallengePacket::encode)
                .decoder(LoginChallengePacket::decode)
                .buildLoginPacketList(XplixGuardForgeNetwork::buildLoginChallenge)
                .consumerNetworkThread(LoginChallengePacket::handleClient)
                .add();

        channel.messageBuilder(LoginProofPacket.class, 1, NetworkDirection.LOGIN_TO_SERVER)
                .loginIndex(LoginProofPacket::getLoginIndex, LoginProofPacket::setLoginIndex)
                .encoder(LoginProofPacket::encode)
                .decoder(LoginProofPacket::decode)
                .consumerNetworkThread(LoginProofPacket::handleServer)
                .add();
    }

    private static List<Pair<String, LoginChallengePacket>> buildLoginChallenge(boolean isLocal) {
        if (isLocal || serverConfig == null || !serverConfig.enabled()) {
            return Collections.emptyList();
        }
        cleanupExpiredNonces();
        byte[] raw = new byte[32];
        RNG.nextBytes(raw);
        String nonce = Base64.getEncoder().encodeToString(raw);
        ISSUED_NONCES.put(nonce, System.currentTimeMillis() + NONCE_TTL_MS);
        return List.of(Pair.of("xplixguard:auth_v1", new LoginChallengePacket(nonce)));
    }

    private static void cleanupExpiredNonces() {
        long now = System.currentTimeMillis();
        ISSUED_NONCES.entrySet().removeIf(e -> now > e.getValue());
    }

    private static String computeLoadedModsFingerprint() {
        List<String> entries = ModList.get().getMods().stream()
                .map(m -> m.getModId() + "@" + m.getVersion().toString())
                .sorted(Comparator.naturalOrder())
                .toList();
        return GuardCrypto.sha256Hex(String.join("\n", entries).getBytes(StandardCharsets.UTF_8));
    }

    public static final class LoginChallengePacket implements IntSupplier {
        private int loginIndex;
        private final String loginNonce;

        public LoginChallengePacket(String loginNonce) {
            this.loginNonce = loginNonce;
        }

        public int getLoginIndex() { return loginIndex; }
        public void setLoginIndex(int idx) { this.loginIndex = idx; }
        @Override public int getAsInt() { return loginIndex; }

        public void encode(FriendlyByteBuf buf) {
            buf.writeUtf(loginNonce, 128);
        }

        public static LoginChallengePacket decode(FriendlyByteBuf buf) {
            return new LoginChallengePacket(buf.readUtf(128));
        }

        public void handleClient(Supplier<NetworkEvent.Context> ctxSupplier) {
            NetworkEvent.Context ctx = ctxSupplier.get();
            ctx.setPacketHandled(true);

            GuardBootstrap.BootstrapResult state = GuardBootstrap.getLastResult();
            if (state == null
                    || state.status() != GuardBootstrap.Status.READY
                    || state.session() == null
                    || state.manifest() == null) {
                channel.reply(new LoginProofPacket(loginNonce, "", "", "", ""), ctx);
                return;
            }

            GuardSession session = state.session();
            GuardManifest manifest = state.manifest();

            if (RuntimeGuard.inspectEnvironment(manifest.allowDebug(), manifest.allowJavaAgents()).isPresent()
                    || XplixGuardForgeClient.findUnauthorizedMod().isPresent()) {
                channel.reply(new LoginProofPacket(loginNonce, "", "", "", ""), ctx);
                return;
            }

            try {
                String modsFingerprint = computeLoadedModsFingerprint();
                String canonical = "mc-login:v1:" + loginNonce + ":" + session.sessionId()
                        + ":" + session.clientSha256() + ":" + modsFingerprint;
                String proof = GuardCrypto.hmacSha256Hex(session.aesKey(), canonical);
                channel.reply(new LoginProofPacket(
                        loginNonce,
                        session.sessionId(),
                        session.clientSha256(),
                        modsFingerprint,
                        proof
                ), ctx);
            } catch (Exception e) {
                GuardLog.error("No se pudo generar la prueba criptográfica para el servidor Forge.");
                channel.reply(new LoginProofPacket(loginNonce, "", "", "", ""), ctx);
            }
        }
    }

    public static final class LoginProofPacket implements IntSupplier {
        private int loginIndex;
        private final String loginNonce;
        private final String sessionId;
        private final String clientSha256;
        private final String modsFingerprint;
        private final String proof;

        public LoginProofPacket(String loginNonce, String sessionId, String clientSha256, String modsFingerprint, String proof) {
            this.loginNonce = loginNonce;
            this.sessionId = sessionId;
            this.clientSha256 = clientSha256;
            this.modsFingerprint = modsFingerprint;
            this.proof = proof;
        }

        public int getLoginIndex() { return loginIndex; }
        public void setLoginIndex(int idx) { this.loginIndex = idx; }
        @Override public int getAsInt() { return loginIndex; }

        public void encode(FriendlyByteBuf buf) {
            buf.writeUtf(loginNonce, 128);
            buf.writeUtf(sessionId, 128);
            buf.writeUtf(clientSha256, 128);
            buf.writeUtf(modsFingerprint, 128);
            buf.writeUtf(proof, 128);
        }

        public static LoginProofPacket decode(FriendlyByteBuf buf) {
            return new LoginProofPacket(
                    buf.readUtf(128),
                    buf.readUtf(128),
                    buf.readUtf(128),
                    buf.readUtf(128),
                    buf.readUtf(128)
            );
        }

        public void handleServer(Supplier<NetworkEvent.Context> ctxSupplier) {
            NetworkEvent.Context ctx = ctxSupplier.get();
            ctx.setPacketHandled(true);

            ServerGuardConfig cfg = serverConfig;
            if (cfg == null || !cfg.enabled()) {
                return;
            }

            Long expiresAt = ISSUED_NONCES.remove(loginNonce);
            if (expiresAt == null || System.currentTimeMillis() > expiresAt) {
                ctx.getNetworkManager().disconnect(Component.literal("Desafío de XplixGuard expirado o inválido."));
                return;
            }

            if (sessionId.isBlank() || clientSha256.isBlank() || modsFingerprint.isBlank() || proof.isBlank()) {
                ctx.getNetworkManager().disconnect(Component.literal(cfg.kickMessage()));
                return;
            }

            String remoteInfo = String.valueOf(ctx.getNetworkManager().getRemoteAddress());
            GuardApiClient.ServerLoginVerifyResult res = GuardApiClient.verifyServerLogin(
                    cfg,
                    sessionId,
                    loginNonce,
                    clientSha256,
                    modsFingerprint,
                    proof,
                    remoteInfo
            );

            if (!res.valid()) {
                String reason = (res.reason() != null && !res.reason().isBlank()) ? res.reason() : cfg.kickMessage();
                GuardLog.warn("Conexión rechazada en login Forge (" + remoteInfo + "): " + reason);
                ctx.getNetworkManager().disconnect(Component.literal(reason));
            } else {
                GuardLog.debug("Jugador Forge verificado criptográficamente en login (" + remoteInfo + ").");
            }
        }
    }
}
