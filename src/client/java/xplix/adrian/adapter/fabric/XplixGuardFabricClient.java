package xplix.adrian.adapter.fabric;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.fabric.api.client.networking.v1.ClientLoginNetworking;
import net.fabricmc.fabric.api.networking.v1.PacketByteBufs;
import net.fabricmc.loader.api.FabricLoader;
import net.fabricmc.loader.api.ModContainer;
import net.fabricmc.loader.api.metadata.ModOrigin;
import net.minecraft.client.MinecraftClient;
import net.minecraft.client.toast.SystemToast;
import net.minecraft.network.PacketByteBuf;
import net.minecraft.text.Text;
import xplix.adrian.adapter.fabric.ui.XplixGuardAlertScreen;
import xplix.adrian.core.GuardBootstrap;
import xplix.adrian.core.crypto.GuardCrypto;
import xplix.adrian.core.logging.GuardLog;
import xplix.adrian.core.memory.InMemoryModVault;
import xplix.adrian.core.net.GuardApiClient;
import xplix.adrian.core.net.GuardManifest;
import xplix.adrian.core.net.GuardSession;
import xplix.adrian.core.security.RuntimeGuard;
import xplix.adrian.core.ui.GuardSplashScreen;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public final class XplixGuardFabricClient implements ClientModInitializer {
    private static final int MAX_CONSECUTIVE_HEARTBEAT_FAILURES = 3;
    private static final AtomicBoolean ALERT_TRIGGERED = new AtomicBoolean(false);

    private static final Set<String> ALWAYS_ALLOWED_ROOTS = Set.of(
            "fabricloader",
            "fabric-api",
            "preloading_tricks",
            "minecraft",
            "java",
            "xplix-guard",
            "xplixguard-public"
    );

    @Override
    public void onInitializeClient() {
        registerServerLoginProofResponder();

        GuardBootstrap.BootstrapResult result = GuardBootstrap.getLastResult();
        if (result == null) {
            Path gameDir = FabricLoader.getInstance().getGameDir();
            String mcVersion = FabricLoader.getInstance()
                    .getModContainer("minecraft")
                    .map(c -> c.getMetadata().getVersion().getFriendlyString())
                    .orElse("unknown");
            result = GuardBootstrap.runPreload(gameDir, "fabric", mcVersion);
            if (result.status() == GuardBootstrap.Status.READY && !result.mountedPaths().isEmpty()) {
                String msg = "PreloadingTricks no interceptó el arranque. Verificá que PreloadingTricks esté instalado correctamente.";
                GuardApiClient.reportEventSync(result.session(), "error", "startup_error", resolvePlayerName(), resolvePlayerUuid(), msg, null);
                failStartup(
                        msg,
                        result.manifest() != null ? result.manifest().branding() : null,
                        false
                );
                return;
            }
        }

        GuardManifest.BrandingInfo branding = result.manifest() != null ? result.manifest().branding() : null;

        switch (result.status()) {
            case INERT, DISABLED -> {
                return;
            }
            case FAILED_FATAL -> {
                if (result.modalAlreadyHandled()) {
                    InMemoryModVault.wipeAndReset();
                    System.exit(1);
                    return;
                }
                failStartup(
                        result.errorMessage() != null ? result.errorMessage() : "Acceso denegado por XplixGuard.",
                        branding,
                        false
                );
                return;
            }
            case FAILED_NETWORK -> {
                boolean strict = result.manifest() == null || result.manifest().strictOnline();
                if (strict) {
                    if (result.modalAlreadyHandled()) {
                        InMemoryModVault.wipeAndReset();
                        System.exit(1);
                        return;
                    }
                    failStartup(
                            (result.errorMessage() != null ? result.errorMessage() : "No se pudo verificar la sesión con el servidor.")
                                    + "\nEsta instancia requiere conexión activa para iniciar.",
                            branding,
                            false
                    );
                    return;
                }
                GuardLog.warn("Sin conexión al servidor (modo offline permitido por la instancia).");
                return;
            }
            case READY -> {
                GuardSession session = result.session();
                GuardManifest manifest = result.manifest();

                Optional<String> envViolation = RuntimeGuard.inspectEnvironment(
                        manifest.allowDebug(),
                        manifest.allowJavaAgents()
                );
                if (envViolation.isPresent()) {
                    GuardApiClient.reportEventSync(
                            session, "security", "runtime_tamper",
                            resolvePlayerName(), resolvePlayerUuid(),
                            envViolation.get(), null
                    );
                    failStartup(envViolation.get(), manifest.branding(), false);
                    return;
                }

                if (!verifyModListOrFail(session, manifest.branding())) {
                    return;
                }
                JsonObject readyDetails = new JsonObject();
                readyDetails.addProperty("mods_count", manifest.mods() != null ? manifest.mods().size() : 0);
                GuardApiClient.reportEventAsync(
                        session, "info", "client_ready",
                        resolvePlayerName(), resolvePlayerUuid(),
                        "Cliente Fabric verificado correctamente (" + (manifest.mods() != null ? manifest.mods().size() : 0) + " mods en RAM).",
                        readyDetails
                );
                syncResources(session, manifest);
                startWatchdogAndHeartbeat(session, manifest);
            }
        }
    }

    private void registerServerLoginProofResponder() {
        ClientLoginNetworking.registerGlobalReceiver(
                XplixGuardFabricServer.AUTH_CHANNEL,
                (client, handler, buf, listenerAdder) -> {
                    String loginNonce;
                    try {
                        loginNonce = buf.readString(128);
                    } catch (Exception e) {
                        return CompletableFuture.completedFuture(null);
                    }

                    GuardBootstrap.BootstrapResult state = GuardBootstrap.getLastResult();
                    if (state == null
                            || state.status() != GuardBootstrap.Status.READY
                            || state.session() == null
                            || state.manifest() == null) {
                        return CompletableFuture.completedFuture(null);
                    }

                    GuardSession session = state.session();
                    GuardManifest manifest = state.manifest();

                    if (RuntimeGuard.inspectEnvironment(manifest.allowDebug(), manifest.allowJavaAgents()).isPresent()) {
                        return CompletableFuture.completedFuture(null);
                    }
                    if (findUnauthorizedMod().isPresent()) {
                        return CompletableFuture.completedFuture(null);
                    }

                    try {
                        String modsFingerprint = computeLoadedModsFingerprint();
                        String canonical = "mc-login:v1:" + loginNonce + ":" + session.sessionId()
                                + ":" + session.clientSha256() + ":" + modsFingerprint;
                        String proof = GuardCrypto.hmacSha256Hex(session.aesKey(), canonical);

                        PacketByteBuf response = PacketByteBufs.create();
                        response.writeString(session.sessionId(), 128);
                        response.writeString(session.clientSha256(), 128);
                        response.writeString(modsFingerprint, 128);
                        response.writeString(proof, 128);
                        return CompletableFuture.completedFuture(response);
                    } catch (Exception e) {
                        GuardLog.error("No se pudo generar la prueba criptográfica para el servidor.");
                        return CompletableFuture.completedFuture(null);
                    }
                }
        );
    }

    private String computeLoadedModsFingerprint() {
        List<String> entries = FabricLoader.getInstance().getAllMods().stream()
                .map(m -> m.getMetadata().getId() + "@" + m.getMetadata().getVersion().getFriendlyString())
                .sorted(Comparator.naturalOrder())
                .toList();
        String joined = String.join("\n", entries);
        return GuardCrypto.sha256Hex(joined.getBytes(StandardCharsets.UTF_8));
    }

    private Optional<ModContainer> findUnauthorizedMod() {
        List<ModContainer> all = findAllUnauthorizedMods();
        return all.isEmpty() ? Optional.empty() : Optional.of(all.get(0));
    }

    private List<ModContainer> findAllUnauthorizedMods() {
        List<ModContainer> bad = new ArrayList<>();
        for (ModContainer mod : FabricLoader.getInstance().getAllMods()) {
            if (!isAuthorized(mod)) {
                bad.add(mod);
            }
        }
        return bad;
    }

    private JsonObject buildUnauthorizedModsDetails(List<ModContainer> mods) {
        JsonObject details = new JsonObject();
        details.addProperty("count", mods.size());
        JsonArray arr = new JsonArray();
        int limit = Math.min(20, mods.size());
        for (int i = 0; i < limit; i++) {
            ModContainer m = mods.get(i);
            JsonObject item = new JsonObject();
            item.addProperty("id", m.getMetadata().getId());
            item.addProperty("name", m.getMetadata().getName());
            item.addProperty("version", m.getMetadata().getVersion().getFriendlyString());
            if (m.getOrigin().getKind() == ModOrigin.Kind.PATH && !m.getOrigin().getPaths().isEmpty()) {
                Path p = m.getOrigin().getPaths().get(0);
                item.addProperty("file", p.getFileName() != null ? p.getFileName().toString() : p.toString());
            }
            arr.add(item);
        }
        details.add("mods", arr);
        return details;
    }

    private String summarizeUnauthorizedMods(List<ModContainer> mods) {
        if (mods.size() == 1) {
            ModContainer m = mods.get(0);
            return "Mod no autorizado detectado: \"" + m.getMetadata().getName() + "\" (" + m.getMetadata().getId() + ").";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(mods.size()).append(" mods no autorizados detectados: ");
        int limit = Math.min(5, mods.size());
        for (int i = 0; i < limit; i++) {
            if (i > 0) sb.append(", ");
            ModContainer m = mods.get(i);
            sb.append('"').append(m.getMetadata().getName()).append("\" (").append(m.getMetadata().getId()).append(')');
        }
        if (mods.size() > limit) sb.append(" y ").append(mods.size() - limit).append(" más");
        sb.append('.');
        return sb.toString();
    }

    private boolean verifyModListOrFail(GuardSession session, GuardManifest.BrandingInfo branding) {
        List<ModContainer> badList = findAllUnauthorizedMods();
        if (!badList.isEmpty()) {
            ModContainer mod = badList.get(0);
            GuardApiClient.reportEventSync(
                    session,
                    "security",
                    "unauthorized_mod",
                    resolvePlayerName(),
                    resolvePlayerUuid(),
                    summarizeUnauthorizedMods(badList),
                    buildUnauthorizedModsDetails(badList)
            );
            failStartup(
                    "Mod no autorizado detectado:\n\"" + mod.getMetadata().getName() + "\" (" + mod.getMetadata().getId() + ").\n\n"
                            + "Sacalo de tu carpeta de mods y volvé a abrir el juego.",
                    branding,
                    true
            );
            return false;
        }
        GuardLog.info("Lista de mods verificada correctamente contra la bóveda en memoria.");
        return true;
    }

    private String resolvePlayerName() {
        try {
            MinecraftClient mc = MinecraftClient.getInstance();
            if (mc != null && mc.getSession() != null) {
                String name = mc.getSession().getUsername();
                if (name != null && !name.isBlank()) return name;
            }
        } catch (Throwable ignored) {
        }
        return RuntimeGuard.resolveCommandLinePlayerName();
    }

    private String resolvePlayerUuid() {
        try {
            MinecraftClient mc = MinecraftClient.getInstance();
            if (mc != null && mc.getSession() != null && mc.getSession().getUuidOrNull() != null) {
                return mc.getSession().getUuidOrNull().toString();
            }
        } catch (Throwable ignored) {
        }
        return RuntimeGuard.resolveCommandLinePlayerUuid();
    }

    private boolean isAuthorized(ModContainer mod) {
        ModContainer current = mod;
        while (current != null) {
            if (ALWAYS_ALLOWED_ROOTS.contains(current.getMetadata().getId())) {
                return true;
            }
            if (current.getOrigin().getKind() == ModOrigin.Kind.PATH) {
                for (Path origin : current.getOrigin().getPaths()) {
                    if (InMemoryModVault.isAuthorizedOrigin(origin)) {
                        return true;
                    }
                }
            }
            current = current.getContainingMod().orElse(null);
        }
        return false;
    }

    private void syncResources(GuardSession session, GuardManifest manifest) {
        GuardManifest.ResourcesInfo resources = manifest.resources();
        if (resources == null || resources.zipUrl() == null || resources.zipUrl().isBlank()) {
            return;
        }

        ExecutorService exec = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "xplixguard-resources");
            t.setDaemon(true);
            return t;
        });

        exec.submit(() -> {
            try {
                Path dest = FabricLoader.getInstance().getGameDir().resolve("resourcepacks");
                Files.createDirectories(dest);
                Path marker = dest.resolve(".xplixguard-resources.sha");

                if (resources.sha256() != null && Files.exists(marker)) {
                    String cached = Files.readString(marker, StandardCharsets.UTF_8).trim();
                    if (GuardCrypto.constantTimeEqualsIgnoreCase(resources.sha256(), cached)) {
                        GuardLog.debug("Resourcepacks ya actualizados; se omite descarga.");
                        return;
                    }
                }

                byte[] zipBytes = GuardApiClient.downloadPublicBytes(resources.zipUrl());
                String contentDigest = GuardCrypto.sha512Hex(zipBytes);
                if (resources.sha256() == null && Files.exists(marker)) {
                    String cached = Files.readString(marker, StandardCharsets.UTF_8).trim();
                    if (GuardCrypto.constantTimeEqualsIgnoreCase(contentDigest, cached)) {
                        return;
                    }
                }

                try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
                    ZipEntry entry;
                    while ((entry = zip.getNextEntry()) != null) {
                        Path out = dest.resolve(entry.getName()).normalize();
                        if (!out.startsWith(dest)) continue;
                        if (entry.isDirectory()) {
                            Files.createDirectories(out);
                        } else {
                            if (out.getParent() != null) {
                                Files.createDirectories(out.getParent());
                            }
                            Files.write(out, zip.readAllBytes());
                        }
                    }
                }

                String stamp = resources.sha256() != null ? resources.sha256() : contentDigest;
                Files.writeString(marker, stamp, StandardCharsets.UTF_8);
                GuardLog.info("Resourcepacks sincronizados correctamente.");

                MinecraftClient mc = MinecraftClient.getInstance();
                if (mc != null) {
                    mc.execute(() -> SystemToast.show(
                            mc.getToastManager(),
                            SystemToast.Type.PERIODIC_NOTIFICATION,
                            Text.literal("XplixGuard"),
                            Text.literal("Resourcepacks actualizados")
                    ));
                }
            } catch (Exception e) {
                GuardLog.warn("No se pudieron sincronizar los resourcepacks.");
                JsonObject details = new JsonObject();
                details.addProperty("exception", e.getClass().getSimpleName());
                if (e.getMessage() != null) details.addProperty("cause", e.getMessage());
                GuardApiClient.reportEventAsync(
                        session, "warn", "resource_sync_error",
                        resolvePlayerName(), resolvePlayerUuid(),
                        "No se pudieron sincronizar los resourcepacks del cliente.",
                        details
                );
            } finally {
                exec.shutdown();
            }
        });
    }

    private void startWatchdogAndHeartbeat(GuardSession session, GuardManifest manifest) {
        int seconds = manifest.heartbeatSeconds();
        AtomicInteger consecutiveErrors = new AtomicInteger(0);

        ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "xplixguard-watchdog");
            t.setDaemon(true);
            return t;
        });

        scheduler.scheduleAtFixedRate(() -> {
            if (ALERT_TRIGGERED.get()) {
                scheduler.shutdown();
                return;
            }

            Optional<String> tamper = RuntimeGuard.inspectRuntimeTampering(manifest.allowDebug());
            if (tamper.isPresent()) {
                scheduler.shutdown();
                GuardApiClient.reportEventSync(
                        session, "security", "runtime_tamper",
                        resolvePlayerName(), resolvePlayerUuid(),
                        tamper.get(), null
                );
                triggerInGameAlert("Integridad comprometida", tamper.get(), manifest.branding(), true);
                return;
            }

            List<ModContainer> unauthorizedList = findAllUnauthorizedMods();
            if (!unauthorizedList.isEmpty()) {
                scheduler.shutdown();
                ModContainer mod = unauthorizedList.get(0);
                GuardApiClient.reportEventSync(
                        session, "security", "unauthorized_mod",
                        resolvePlayerName(), resolvePlayerUuid(),
                        "Alteración en ejecución — " + summarizeUnauthorizedMods(unauthorizedList),
                        buildUnauthorizedModsDetails(unauthorizedList)
                );
                triggerInGameAlert(
                        "Mod no autorizado detectado",
                        "Alteración de mods detectada en ejecución: \"" + mod.getMetadata().getName() + "\".",
                        manifest.branding(),
                        true
                );
                return;
            }

            GuardApiClient.HeartbeatResult res = GuardApiClient.sendHeartbeat(session);
            if (res.shouldClose()) {
                scheduler.shutdown();
                triggerInGameAlert("Sesión cerrada", res.reason(), manifest.branding(), false);
                return;
            }
            if (res.networkError()) {
                int count = consecutiveErrors.incrementAndGet();
                if (manifest.strictOnline() && count >= MAX_CONSECUTIVE_HEARTBEAT_FAILURES) {
                    scheduler.shutdown();
                    triggerInGameAlert(
                            "Conexión perdida",
                            "Se perdió la conexión con el servidor de verificación de XplixGuard.",
                            manifest.branding(),
                            false
                    );
                }
            } else {
                consecutiveErrors.set(0);
            }
        }, seconds, seconds, TimeUnit.SECONDS);
    }

    private void failStartup(String message, GuardManifest.BrandingInfo branding, boolean offerOpenModsFolder) {
        GuardLog.error(message);
        InMemoryModVault.wipeAndReset();

        String discordUrl = (branding != null && branding.discordUrl() != null && !branding.discordUrl().isBlank())
                ? branding.discordUrl()
                : null;
        Path modsDir = FabricLoader.getInstance().getGameDir().resolve("mods");

        while (true) {
            List<GuardSplashScreen.ModalAction> actions = new ArrayList<>();
            if (offerOpenModsFolder) {
                actions.add(new GuardSplashScreen.ModalAction("open_mods", "Abrir carpeta mods", false));
            }
            if (discordUrl != null) {
                actions.add(new GuardSplashScreen.ModalAction("discord", "Soporte", false));
            }
            actions.add(new GuardSplashScreen.ModalAction("close", "Cerrar", true));

            String choice = GuardSplashScreen.showStandaloneModal(
                    "XplixGuard — Acceso denegado",
                    message,
                    true,
                    branding,
                    actions
            );
            if ("open_mods".equals(choice)) {
                GuardSplashScreen.openDirectorySafely(modsDir);
                continue;
            }
            if ("discord".equals(choice)) {
                GuardSplashScreen.openUrlSafely(discordUrl);
                continue;
            }
            break;
        }

        GuardSplashScreen.closeActive();
        System.exit(1);
    }

    private void triggerInGameAlert(
            String title,
            String reason,
            GuardManifest.BrandingInfo branding,
            boolean isCritical
    ) {
        if (!ALERT_TRIGGERED.compareAndSet(false, true)) {
            return;
        }
        GuardLog.error(title + ": " + reason);
        InMemoryModVault.wipeAndReset();

        MinecraftClient mc = MinecraftClient.getInstance();
        if (mc != null) {
            mc.execute(() -> {
                try {
                    if (mc.world != null) {
                        mc.disconnect();
                    }
                    mc.setScreen(new XplixGuardAlertScreen(title, reason, branding, isCritical));
                } catch (Exception e) {
                    mc.scheduleStop();
                }
            });
        } else {
            System.exit(isCritical ? 1 : 0);
        }
    }
}
