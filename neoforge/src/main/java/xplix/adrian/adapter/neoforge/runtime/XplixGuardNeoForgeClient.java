package xplix.adrian.adapter.neoforge.runtime;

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
                failStartup(
                        "XplixGuardNeoForgeLocator no interceptó el arranque de NeoForge. Verificá que el JAR esté en mods/.",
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
                    failStartup(envViolation.get(), manifest.branding(), false);
                    return;
                }

                verifyModListOrFail(manifest.branding());
                syncResources(manifest);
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
        for (IModFileInfo fileInfo : ModList.get().getModFiles()) {
            IModFile modFile = fileInfo.getFile();
            if (isModFileAuthorized(fileInfo, modFile)) {
                continue;
            }
            if (!fileInfo.getMods().isEmpty()) {
                return Optional.of(fileInfo.getMods().get(0));
            }
        }
        return Optional.empty();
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

    private static void verifyModListOrFail(GuardManifest.BrandingInfo branding) {
        Optional<IModInfo> bad = findUnauthorizedMod();
        if (bad.isPresent()) {
            IModInfo mod = bad.get();
            failStartup(
                    "Mod no autorizado detectado:\n\"" + mod.getDisplayName() + "\" (" + mod.getModId() + ").\n\n"
                            + "Sacalo de tu carpeta de mods y volvé a abrir el juego.",
                    branding,
                    true
            );
            return;
        }
        GuardLog.info("Lista de mods NeoForge verificada correctamente contra la bóveda en memoria.");
    }

    private static void syncResources(GuardManifest manifest) {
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
                triggerInGameAlert("Integridad comprometida", tamper.get(), manifest.branding(), true);
                return;
            }

            Optional<IModInfo> unauthorized = findUnauthorizedMod();
            if (unauthorized.isPresent()) {
                scheduler.shutdown();
                IModInfo mod = unauthorized.get();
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
