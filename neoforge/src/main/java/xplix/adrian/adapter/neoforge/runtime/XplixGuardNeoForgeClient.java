package xplix.adrian.adapter.neoforge.runtime;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.Font;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.toasts.SystemToast;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.network.chat.Component;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.ModList;
import net.neoforged.fml.event.lifecycle.FMLClientSetupEvent;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.client.event.ScreenEvent;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.neoforgespi.language.IModFileInfo;
import net.neoforged.neoforgespi.language.IModInfo;
import net.neoforged.neoforgespi.locating.IModFile;
import xplix.adrian.core.GuardBootstrap;
import xplix.adrian.core.crypto.GuardCrypto;
import xplix.adrian.core.logging.GuardLog;
import xplix.adrian.core.memory.InMemoryModVault;
import xplix.adrian.core.net.GuardApiClient;
import xplix.adrian.core.net.GuardManifest;
import xplix.adrian.core.net.GuardSession;
import xplix.adrian.core.security.RuntimeGuard;
import xplix.adrian.core.ui.GuardSplashScreen;

import java.awt.Color;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public final class XplixGuardNeoForgeClient {
    private static final int MAX_CONSECUTIVE_HEARTBEAT_FAILURES = 3;
    private static final AtomicBoolean ALERT_TRIGGERED = new AtomicBoolean(false);
    private static final AtomicBoolean WELCOME_TOAST_SHOWN = new AtomicBoolean(false);

    private static final Set<String> ALWAYS_ALLOWED_MOD_IDS = Set.of(
            "minecraft",
            "neoforge",
            "xplixguard"
    );

    private XplixGuardNeoForgeClient() {}

    public static void init(IEventBus modEventBus) {
        modEventBus.addListener(XplixGuardNeoForgeClient::onClientSetup);
        NeoForge.EVENT_BUS.addListener(XplixGuardNeoForgeClient::onScreenRenderPost);
    }

    private static void onClientSetup(FMLClientSetupEvent event) {
        GuardBootstrap.BootstrapResult result = GuardBootstrap.getLastResult();
        if (result == null) {
            Path gameDir = FMLPaths.GAMEDIR.get();
            result = GuardBootstrap.runPreload(gameDir, "neoforge", "1.21.1");
            if (result.status() == GuardBootstrap.Status.READY && !result.mountedPaths().isEmpty()) {
                String msg = "XplixGuardNeoForgeLocator no interceptó el arranque de NeoForge. Verificá que el JAR esté en mods/.";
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
                        "Cliente NeoForge verificado correctamente (" + (manifest.mods() != null ? manifest.mods().size() : 0) + " mods en RAM).",
                        readyDetails
                );
                syncResources(session, manifest);
                startWatchdogAndHeartbeat(session, manifest);
            }
        }
    }

    private static void onScreenRenderPost(ScreenEvent.Render.Post event) {
        if (!(event.getScreen() instanceof TitleScreen)) {
            return;
        }
        GuardBootstrap.BootstrapResult res = GuardBootstrap.getLastResult();
        if (res == null || res.status() != GuardBootstrap.Status.READY || res.manifest() == null) {
            return;
        }

        Minecraft mc = Minecraft.getInstance();
        if (mc == null || mc.font == null) return;

        GuardManifest manifest = res.manifest();
        GuardManifest.BrandingInfo branding = manifest.branding();
        String brandName = (branding != null && branding.name() != null && !branding.name().isBlank())
                ? branding.name()
                : "XplixGuard";

        if (WELCOME_TOAST_SHOWN.compareAndSet(false, true)) {
            int modCount = manifest.mods() != null ? manifest.mods().size() : 0;
            String desc = brandName + " (" + modCount + " mod" + (modCount == 1 ? "" : "s") + " en RAM)";
            SystemToast.addOrUpdate(
                    mc.getToasts(),
                    SystemToast.SystemToastId.PERIODIC_NOTIFICATION,
                    Component.literal("XplixGuard • Protegido"),
                    Component.literal(desc)
            );
        }

        int accentArgb = 0xFFE5E7EB;
        if (branding != null && branding.accentColor() != null) {
            Color parsed = GuardSplashScreen.parseHexColor(branding.accentColor());
            if (parsed != null) {
                accentArgb = 0xFF000000 | (parsed.getRGB() & 0x00FFFFFF);
            }
        }

        GuiGraphics g = event.getGuiGraphics();
        Font font = mc.font;
        String badgeText = "XplixGuard  •  " + brandName;
        int pillW = font.width(badgeText) + 24;
        int pillH = 18;
        int x = g.guiWidth() - pillW - 8;
        int y = 8;

        g.fill(x, y, x + pillW, y + pillH, 0xCC121418);
        g.fill(x, y, x + 2, y + pillH, accentArgb);
        g.fill(x, y, x + pillW, y + 1, 0xFF262A33);
        g.fill(x, y + pillH - 1, x + pillW, y + pillH, 0xFF262A33);
        g.fill(x + pillW - 1, y, x + pillW, y + pillH, 0xFF262A33);
        g.fill(x + 8, y + 6, x + 13, y + 11, 0xFF10B981);
        g.drawString(font, badgeText, x + 18, y + 5, 0xFFF3F4F6);
    }

    static Optional<IModInfo> findUnauthorizedMod() {
        List<IModFileInfo> all = findAllUnauthorizedModFiles();
        for (IModFileInfo fileInfo : all) {
            if (!fileInfo.getMods().isEmpty()) {
                return Optional.of(fileInfo.getMods().get(0));
            }
        }
        return Optional.empty();
    }

    private static List<IModFileInfo> findAllUnauthorizedModFiles() {
        List<IModFileInfo> bad = new ArrayList<>();
        for (IModFileInfo fileInfo : ModList.get().getModFiles()) {
            IModFile modFile = fileInfo.getFile();
            if (isModFileAuthorized(fileInfo, modFile)) {
                continue;
            }
            if (!fileInfo.getMods().isEmpty()) {
                bad.add(fileInfo);
            }
        }
        return bad;
    }

    private static JsonObject buildUnauthorizedModsDetails(List<IModFileInfo> files) {
        JsonObject details = new JsonObject();
        JsonArray arr = new JsonArray();
        int totalMods = 0;
        for (IModFileInfo fileInfo : files) {
            Path p = fileInfo.getFile() != null ? fileInfo.getFile().getFilePath() : null;
            String fileName = (p != null && p.getFileName() != null) ? p.getFileName().toString() : null;
            for (IModInfo m : fileInfo.getMods()) {
                totalMods++;
                if (arr.size() < 20) {
                    JsonObject item = new JsonObject();
                    item.addProperty("id", m.getModId());
                    item.addProperty("name", m.getDisplayName());
                    item.addProperty("version", m.getVersion().toString());
                    if (fileName != null) item.addProperty("file", fileName);
                    arr.add(item);
                }
            }
        }
        details.addProperty("count", totalMods);
        details.add("mods", arr);
        return details;
    }

    private static String summarizeUnauthorizedMods(List<IModFileInfo> files) {
        List<IModInfo> mods = new ArrayList<>();
        for (IModFileInfo f : files) mods.addAll(f.getMods());
        if (mods.isEmpty()) return "Mod no autorizado detectado.";
        if (mods.size() == 1) {
            IModInfo m = mods.get(0);
            return "Mod no autorizado detectado: \"" + m.getDisplayName() + "\" (" + m.getModId() + ").";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(mods.size()).append(" mods no autorizados detectados: ");
        int limit = Math.min(5, mods.size());
        for (int i = 0; i < limit; i++) {
            if (i > 0) sb.append(", ");
            IModInfo m = mods.get(i);
            sb.append('"').append(m.getDisplayName()).append("\" (").append(m.getModId()).append(')');
        }
        if (mods.size() > limit) sb.append(" y ").append(mods.size() - limit).append(" más");
        sb.append('.');
        return sb.toString();
    }

    private static String resolvePlayerName() {
        try {
            Minecraft mc = Minecraft.getInstance();
            if (mc != null && mc.getUser() != null) {
                String name = mc.getUser().getName();
                if (name != null && !name.isBlank()) return name;
            }
        } catch (Throwable ignored) {
        }
        return RuntimeGuard.resolveCommandLinePlayerName();
    }

    private static String resolvePlayerUuid() {
        try {
            Minecraft mc = Minecraft.getInstance();
            if (mc != null && mc.getUser() != null && mc.getUser().getProfileId() != null) {
                return mc.getUser().getProfileId().toString();
            }
        } catch (Throwable ignored) {
        }
        return RuntimeGuard.resolveCommandLinePlayerUuid();
    }

    private static boolean isModFileAuthorized(IModFileInfo fileInfo, IModFile modFile) {
        if (modFile == null) return false;

        if (InMemoryModVault.isAuthorizedOrigin(modFile.getFilePath())) {
            return true;
        }
        try {
            if (modFile.getSecureJar() != null && InMemoryModVault.isAuthorizedOrigin(modFile.getSecureJar().getPrimaryPath())) {
                return true;
            }
        } catch (Exception ignored) {
        }

        if (modFile.getType() != IModFile.Type.MOD && fileInfo.getMods().isEmpty()) {
            return true;
        }

        if (!fileInfo.getMods().isEmpty()) {
            boolean allAllowed = true;
            for (IModInfo info : fileInfo.getMods()) {
                if (!ALWAYS_ALLOWED_MOD_IDS.contains(info.getModId())) {
                    allAllowed = false;
                    break;
                }
            }
            if (allAllowed) return true;
        }

        return false;
    }

    private static boolean verifyModListOrFail(GuardSession session, GuardManifest.BrandingInfo branding) {
        List<IModFileInfo> badFiles = findAllUnauthorizedModFiles();
        if (!badFiles.isEmpty()) {
            IModInfo mod = badFiles.get(0).getMods().get(0);
            GuardApiClient.reportEventSync(
                    session,
                    "security",
                    "unauthorized_mod",
                    resolvePlayerName(),
                    resolvePlayerUuid(),
                    summarizeUnauthorizedMods(badFiles),
                    buildUnauthorizedModsDetails(badFiles)
            );
            failStartup(
                    "Mod no autorizado detectado:\n\"" + mod.getDisplayName() + "\" (" + mod.getModId() + ").\n\n"
                            + "Sacalo de tu carpeta de mods y volvé a abrir el juego.",
                    branding,
                    true
            );
            return false;
        }
        GuardLog.info("Lista de mods NeoForge verificada correctamente contra la bóveda en memoria.");
        return true;
    }

    private static void syncResources(GuardSession session, GuardManifest manifest) {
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
                Path dest = FMLPaths.GAMEDIR.get().resolve("resourcepacks");
                Files.createDirectories(dest);
                Path marker = dest.resolve(".xplixguard-resources.sha");

                if (resources.sha256() != null && Files.exists(marker)) {
                    String cached = Files.readString(marker, StandardCharsets.UTF_8).trim();
                    if (GuardCrypto.constantTimeEqualsIgnoreCase(resources.sha256(), cached)) {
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

                Minecraft mc = Minecraft.getInstance();
                if (mc != null) {
                    mc.execute(() -> SystemToast.addOrUpdate(
                            mc.getToasts(),
                            SystemToast.SystemToastId.PERIODIC_NOTIFICATION,
                            Component.literal("XplixGuard"),
                            Component.literal("Resourcepacks actualizados")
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

    private static void startWatchdogAndHeartbeat(GuardSession session, GuardManifest manifest) {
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

            List<IModFileInfo> unauthorizedFiles = findAllUnauthorizedModFiles();
            if (!unauthorizedFiles.isEmpty()) {
                scheduler.shutdown();
                IModInfo mod = unauthorizedFiles.get(0).getMods().get(0);
                GuardApiClient.reportEventSync(
                        session, "security", "unauthorized_mod",
                        resolvePlayerName(), resolvePlayerUuid(),
                        "Alteración en ejecución — " + summarizeUnauthorizedMods(unauthorizedFiles),
                        buildUnauthorizedModsDetails(unauthorizedFiles)
                );
                triggerInGameAlert(
                        "Mod no autorizado detectado",
                        "Alteración de mods detectada en ejecución: \"" + mod.getDisplayName() + "\".",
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

    private static void failStartup(String message, GuardManifest.BrandingInfo branding, boolean offerOpenModsFolder) {
        GuardLog.error(message);
        InMemoryModVault.wipeAndReset();

        String discordUrl = (branding != null && branding.discordUrl() != null && !branding.discordUrl().isBlank())
                ? branding.discordUrl()
                : null;
        Path modsDir = FMLPaths.MODSDIR.get();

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

    private static void triggerInGameAlert(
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

        Minecraft mc = Minecraft.getInstance();
        if (mc != null) {
            mc.execute(() -> {
                try {
                    if (mc.level != null) {
                        mc.disconnect(new XplixGuardNeoForgeAlertScreen(title, reason, branding, isCritical));
                        return;
                    }
                    mc.setScreen(new XplixGuardNeoForgeAlertScreen(title, reason, branding, isCritical));
                } catch (Exception e) {
                    mc.stop();
                }
            });
        } else {
            System.exit(isCritical ? 1 : 0);
        }
    }
}
