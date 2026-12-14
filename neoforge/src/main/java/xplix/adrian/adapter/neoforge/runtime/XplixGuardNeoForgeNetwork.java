package xplix.adrian.adapter.neoforge.runtime;

import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.network.protocol.configuration.ServerConfigurationPacketListener;
import net.minecraft.resources.ResourceLocation;
import net.minecraft.server.network.ConfigurationTask;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.ModList;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.network.configuration.ICustomConfigurationTask;
import net.neoforged.neoforge.network.event.RegisterConfigurationTasksEvent;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlersEvent;
import net.neoforged.neoforge.network.handling.IPayloadContext;
import net.neoforged.neoforge.network.registration.HandlerThread;
import net.neoforged.neoforge.network.registration.PayloadRegistrar;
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
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

public final class XplixGuardNeoForgeNetwork {
    private static final long NONCE_TTL_MS = 60_000L;
    private static final SecureRandom RNG = new SecureRandom();
    private static final Map<String, Long> ISSUED_NONCES = new ConcurrentHashMap<>();

    private static volatile ServerGuardConfig serverConfig = null;

    private XplixGuardNeoForgeNetwork() {}

    public static void initServerConfig() {
        Optional<ServerGuardConfig> cfg = ServerGuardConfig.loadOrCreateTemplate(FMLPaths.CONFIGDIR.get());
        if (cfg.isPresent()) {
            serverConfig = cfg.get();
            GuardLog.info("Verificación criptográfica lado servidor NeoForge ACTIVADA.");
        } else {
            GuardLog.info("Verificación lado servidor NeoForge desactivada (editar config/xplixguard-server.json para activarla).");
        }
    }

    public static void register(IEventBus modEventBus) {
        modEventBus.addListener(XplixGuardNeoForgeNetwork::onRegisterPayloads);
        modEventBus.addListener(XplixGuardNeoForgeNetwork::onRegisterConfigurationTasks);
    }

    private static void onRegisterPayloads(RegisterPayloadHandlersEvent event) {
        PayloadRegistrar registrar = event.registrar("1")
                .optional()
                .executesOn(HandlerThread.NETWORK);

        registrar.configurationToClient(
                ChallengePayload.TYPE,
                ChallengePayload.STREAM_CODEC,
                XplixGuardNeoForgeNetwork::handleChallengeOnClient
        );
        registrar.configurationToServer(
                ProofPayload.TYPE,
                ProofPayload.STREAM_CODEC,
                XplixGuardNeoForgeNetwork::handleProofOnServer
        );
    }

    private static void onRegisterConfigurationTasks(RegisterConfigurationTasksEvent event) {
        ServerGuardConfig cfg = serverConfig;
        if (cfg == null || !cfg.enabled()) {
            return;
        }
        ServerConfigurationPacketListener listener = event.getListener();
        if (listener.getConnection().isMemoryConnection()) {
            return;
        }
        if (!listener.hasChannel(ChallengePayload.TYPE)) {
            listener.disconnect(Component.literal(cfg.kickMessage()));
            return;
        }

        cleanupExpiredNonces();
        byte[] raw = new byte[32];
        RNG.nextBytes(raw);
        String nonce = Base64.getEncoder().encodeToString(raw);
        ISSUED_NONCES.put(nonce, System.currentTimeMillis() + NONCE_TTL_MS);

        event.register(new GuardAuthConfigurationTask(nonce));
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

    private static void handleChallengeOnClient(ChallengePayload payload, IPayloadContext context) {
        String loginNonce = payload.loginNonce();
        GuardBootstrap.BootstrapResult state = GuardBootstrap.getLastResult();
        if (state == null
                || state.status() != GuardBootstrap.Status.READY
                || state.session() == null
                || state.manifest() == null) {
            context.reply(new ProofPayload(loginNonce, "", "", "", ""));
            return;
        }

        GuardSession session = state.session();
        GuardManifest manifest = state.manifest();

        if (RuntimeGuard.inspectEnvironment(manifest.allowDebug(), manifest.allowJavaAgents()).isPresent()
                || XplixGuardNeoForgeClient.findUnauthorizedMod().isPresent()) {
            context.reply(new ProofPayload(loginNonce, "", "", "", ""));
            return;
        }

        try {
            String modsFingerprint = computeLoadedModsFingerprint();
            String canonical = "mc-login:v1:" + loginNonce + ":" + session.sessionId()
                    + ":" + session.clientSha256() + ":" + modsFingerprint;
            String proof = GuardCrypto.hmacSha256Hex(session.aesKey(), canonical);
            context.reply(new ProofPayload(
                    loginNonce,
                    session.sessionId(),
                    session.clientSha256(),
                    modsFingerprint,
                    proof
            ));
        } catch (Exception e) {
            GuardLog.error("No se pudo generar la prueba criptográfica para el servidor NeoForge.");
            context.reply(new ProofPayload(loginNonce, "", "", "", ""));
        }
    }

    private static void handleProofOnServer(ProofPayload payload, IPayloadContext context) {
        ServerGuardConfig cfg = serverConfig;
        if (cfg == null || !cfg.enabled()) {
            context.finishCurrentTask(GuardAuthConfigurationTask.TYPE);
            return;
        }

        Long expiresAt = ISSUED_NONCES.remove(payload.loginNonce());
        if (expiresAt == null || System.currentTimeMillis() > expiresAt) {
            context.disconnect(Component.literal("Desafío de XplixGuard expirado o inválido."));
            return;
        }

        if (payload.sessionId().isBlank()
                || payload.clientSha256().isBlank()
                || payload.modsFingerprint().isBlank()
                || payload.proof().isBlank()) {
            context.disconnect(Component.literal(cfg.kickMessage()));
            return;
        }

        String remoteInfo = String.valueOf(context.connection().getRemoteAddress());
        GuardApiClient.ServerLoginVerifyResult res = GuardApiClient.verifyServerLogin(
                cfg,
                payload.sessionId(),
                payload.loginNonce(),
                payload.clientSha256(),
                payload.modsFingerprint(),
                payload.proof(),
                remoteInfo
        );

        if (!res.valid()) {
            String reason = (res.reason() != null && !res.reason().isBlank()) ? res.reason() : cfg.kickMessage();
            GuardLog.warn("Conexión rechazada en login NeoForge (" + remoteInfo + "): " + reason);
            context.disconnect(Component.literal(reason));
        } else {
            GuardLog.debug("Jugador NeoForge verificado criptográficamente en login (" + remoteInfo + ").");
            context.finishCurrentTask(GuardAuthConfigurationTask.TYPE);
        }
    }

    public record GuardAuthConfigurationTask(String loginNonce) implements ICustomConfigurationTask {
        public static final ConfigurationTask.Type TYPE = new ConfigurationTask.Type(
                ResourceLocation.fromNamespaceAndPath(XplixGuardNeoForgeMod.MOD_ID, "auth_v1")
        );

        @Override
        public void run(Consumer<CustomPacketPayload> sender) {
            sender.accept(new ChallengePayload(loginNonce));
        }

        @Override
        public ConfigurationTask.Type type() {
            return TYPE;
        }
    }

    public record ChallengePayload(String loginNonce) implements CustomPacketPayload {
        public static final CustomPacketPayload.Type<ChallengePayload> TYPE = new CustomPacketPayload.Type<>(
                ResourceLocation.fromNamespaceAndPath(XplixGuardNeoForgeMod.MOD_ID, "auth_challenge_v1")
        );

        public static final StreamCodec<FriendlyByteBuf, ChallengePayload> STREAM_CODEC = StreamCodec.of(
                (buf, p) -> buf.writeUtf(p.loginNonce(), 128),
                buf -> new ChallengePayload(buf.readUtf(128))
        );

        @Override
        public CustomPacketPayload.Type<? extends CustomPacketPayload> type() {
            return TYPE;
        }
    }

    public record ProofPayload(
            String loginNonce,
            String sessionId,
            String clientSha256,
            String modsFingerprint,
            String proof
    ) implements CustomPacketPayload {
        public static final CustomPacketPayload.Type<ProofPayload> TYPE = new CustomPacketPayload.Type<>(
                ResourceLocation.fromNamespaceAndPath(XplixGuardNeoForgeMod.MOD_ID, "auth_proof_v1")
        );

        public static final StreamCodec<FriendlyByteBuf, ProofPayload> STREAM_CODEC = StreamCodec.of(
                (buf, p) -> {
                    buf.writeUtf(p.loginNonce(), 128);
                    buf.writeUtf(p.sessionId(), 128);
                    buf.writeUtf(p.clientSha256(), 128);
                    buf.writeUtf(p.modsFingerprint(), 128);
                    buf.writeUtf(p.proof(), 128);
                },
                buf -> new ProofPayload(
                        buf.readUtf(128),
                        buf.readUtf(128),
                        buf.readUtf(128),
                        buf.readUtf(128),
                        buf.readUtf(128)
                )
        );

        @Override
        public CustomPacketPayload.Type<? extends CustomPacketPayload> type() {
            return TYPE;
        }
    }
}
