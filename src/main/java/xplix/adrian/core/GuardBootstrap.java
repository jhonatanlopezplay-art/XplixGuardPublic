package xplix.adrian.core;

import xplix.adrian.core.config.PackSyncConfig;
import xplix.adrian.core.crypto.GuardCrypto;
import xplix.adrian.core.logging.GuardLog;
import xplix.adrian.core.memory.InMemoryModVault;
import xplix.adrian.core.net.GuardApiClient;
import xplix.adrian.core.net.GuardManifest;
import xplix.adrian.core.net.GuardSession;
import xplix.adrian.core.security.RuntimeGuard;
import xplix.adrian.core.ui.GuardProgressListener;
import xplix.adrian.core.ui.GuardSplashScreen;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;


public final class GuardBootstrap {
    private static final int MAX_PARALLEL_DOWNLOADS = 4;
    private static volatile BootstrapResult lastResult = null;

    private GuardBootstrap() {}

    public enum Status {
        INERT,
        DISABLED,
        READY,
        FAILED_FATAL,
        FAILED_NETWORK
    }

    public record BootstrapResult(
            Status status,
            PackSyncConfig config,
            GuardSession session,
            GuardManifest manifest,
            List<Path> mountedPaths,
            String errorMessage,
            boolean modalAlreadyHandled
    ) {}

    public static BootstrapResult getLastResult() {
        return lastResult;
    }

    public static synchronized BootstrapResult runPreload(Path gameDir, String loaderName, String mcVersion) {
        if (lastResult != null) {
            return lastResult;
        }

        cleanupLegacyTempDirs();

        Optional<PackSyncConfig> configOpt;
        try {
            configOpt = PackSyncConfig.load(gameDir);
        } catch (PackSyncConfig.ConfigException e) {
            GuardLog.error(e.getMessage());
            lastResult = new BootstrapResult(Status.FAILED_FATAL, null, null, null, List.of(), e.getMessage(), false);
            return lastResult;
        }

        if (configOpt.isEmpty()) {
            GuardLog.debug("Sin pack-sync.json; XplixGuard queda inerte en esta instancia.");
            lastResult = new BootstrapResult(Status.INERT, null, null, null, List.of(), null, false);
            return lastResult;
        }

        PackSyncConfig config = configOpt.get();
        GuardSplashScreen splash = GuardSplashScreen.open();
        GuardProgressListener progress = splash != null ? splash : GuardProgressListener.NOOP;

        try {
            while (true) {
                BootstrapResult attempt = executeAttempt(config, loaderName, mcVersion, progress);

                if (attempt.status() == Status.READY || attempt.status() == Status.DISABLED) {
                    if (attempt.status() == Status.READY) {
                        progress.onPhase("Entorno seguro listo • Iniciando Minecraft", 100);
                        sleepQuietly(220);
                    }
                    lastResult = attempt;
                    return lastResult;
                }

                if (attempt.status() == Status.FAILED_NETWORK && splash != null) {
                    boolean strict = attempt.manifest() == null || attempt.manifest().strictOnline();
                    if (!strict) {
                        lastResult = attempt;
                        return lastResult;
                    }
                    String choice = showErrorModal(
                            splash,
                            "Error de conexión",
                            (attempt.errorMessage() != null ? attempt.errorMessage() : "No se pudo conectar con el servidor de XplixGuard.")
                                    + "\n\nVerificá tu conexión a internet e intentá de nuevo.",
                            false,
                            true,
                            attempt.manifest() != null ? attempt.manifest().branding() : null
                    );
                    if ("retry".equals(choice)) {
                        progress.onPhase("Reintentando conexión segura...", -1);
                        progress.onDetail("Protocolo v2 • ECDH + AES-256-GCM");
                        continue;
                    }
                    lastResult = new BootstrapResult(
                            attempt.status(), attempt.config(), attempt.session(), attempt.manifest(),
                            List.of(), attempt.errorMessage(), true
                    );
                    return lastResult;
                }

                // Error fatal durante precarga
                if (attempt.status() == Status.FAILED_FATAL && splash != null) {
                    showErrorModal(
                            splash,
                            "Acceso denegado",
                            attempt.errorMessage() != null ? attempt.errorMessage() : "No se pudo verificar esta instancia.",
                            true,
                            false,
                            attempt.manifest() != null ? attempt.manifest().branding() : null
                    );
                    lastResult = new BootstrapResult(
                            attempt.status(), attempt.config(), attempt.session(), attempt.manifest(),
                            List.of(), attempt.errorMessage(), true
                    );
                    return lastResult;
                }

                lastResult = attempt;
                return lastResult;
            }
        } finally {
            GuardSplashScreen.closeActive();
        }
    }

    private static BootstrapResult executeAttempt(
            PackSyncConfig config,
            String loaderName,
            String mcVersion,
            GuardProgressListener progress
    ) {
        progress.onPhase("Preparando bóveda en memoria...", -1);
        progress.onDetail("Zero-Disk • Sin archivos temporales en disco");

        try {
            boolean requireUrlProtocol = "fabric".equalsIgnoreCase(loaderName);
            InMemoryModVault.initialize(requireUrlProtocol);
        } catch (IOException e) {
            String msg = "No se pudo inicializar la bóveda en memoria de XplixGuard.";
            GuardLog.error(msg);
            return new BootstrapResult(Status.FAILED_FATAL, config, null, null, List.of(), msg, false);
        }

        GuardLog.info("Iniciando sesión segura (Protocolo v2 / Zero-Disk)...");
        progress.onPhase("Negociando claves efímeras ECDH...", 12);
        progress.onDetail("Resolviendo desafío criptográfico + Proof-of-Work");

        String selfSha256 = RuntimeGuard.computeSelfSha256();
        String deviceHash = RuntimeGuard.computeDeviceFingerprint(config.packCode());

        GuardSession session;
        GuardManifest manifest;
        try {
            session = GuardApiClient.handshake(config, loaderName, mcVersion, deviceHash, selfSha256);
            progress.onPhase("Verificando manifest firmado...", 24);
            manifest = GuardApiClient.fetchManifest(config, session);
        } catch (GuardApiClient.GuardApiException e) {
            GuardLog.error(e.getMessage());
            Status st = e.isFatal() ? Status.FAILED_FATAL : Status.FAILED_NETWORK;
            return new BootstrapResult(st, config, null, null, List.of(), e.getMessage(), false);
        }

        if (manifest.branding() != null) {
            progress.onBranding(manifest.branding());
        }

        if (!manifest.enabled()) {
            GuardLog.info("Protección desactivada en el panel para esta instancia.");
            return new BootstrapResult(Status.DISABLED, config, session, manifest, List.of(), null, false);
        }

        progress.onPhase("Validando integridad del entorno...", 30);
        progress.onDetail("Comprobando seguridad de la JVM");

        Optional<String> envViolation = RuntimeGuard.inspectEnvironment(
                manifest.allowDebug(),
                manifest.allowJavaAgents()
        );
        if (envViolation.isPresent()) {
            String msg = envViolation.get();
            GuardLog.error(msg);
            GuardApiClient.reportEventSync(session, "security", "runtime_tamper", msg, null);
            return new BootstrapResult(Status.FAILED_FATAL, config, session, manifest, List.of(), msg, false);
        }

        List<GuardManifest.ModEntry> mods = manifest.mods();
        if (mods.isEmpty()) {
            GuardLog.info("Sesión verificada (0 mods remotos declarados).");
            return new BootstrapResult(Status.READY, config, session, manifest, List.of(), null, false);
        }

        int totalMods = mods.size();
        GuardLog.info("Descargando y montando " + totalMods + " mod(s) en memoria...");
        progress.onPhase("Descargando y descifrando mods en RAM...", 35);
        progress.onDetail("0 / " + totalMods + " mods • AES-256-GCM Zero-Disk");

        List<Path> mounted = new ArrayList<>();
        int poolSize = Math.min(MAX_PARALLEL_DOWNLOADS, totalMods);
        AtomicInteger threadNum = new AtomicInteger(1);
        AtomicInteger completedCount = new AtomicInteger(0);
        AtomicLong totalBytesDownloaded = new AtomicLong(0L);
        long startNanos = System.nanoTime();

        ExecutorService pool = Executors.newFixedThreadPool(poolSize, r -> {
            Thread t = new Thread(r, "xplixguard-dl-" + threadNum.getAndIncrement());
            t.setDaemon(true);
            return t;
        });

        try {
            List<Future<List<Path>>> futures = new ArrayList<>(totalMods);
            for (GuardManifest.ModEntry mod : mods) {
                futures.add(pool.submit(() -> {
                    byte[] jarBytes = null;
                    try {
                        jarBytes = mod.isProtected()
                                ? GuardApiClient.downloadProtectedModBytes(session, mod)
                                : GuardApiClient.downloadPublicModBytes(mod);
                        long bytesNow = totalBytesDownloaded.addAndGet(jarBytes.length);
                        List<Path> paths = InMemoryModVault.mountJarBytes(jarBytes, true);

                        int done = completedCount.incrementAndGet();
                        int pct = 35 + Math.round((done * 62f) / totalMods);
                        double elapsedSec = Math.max(0.05, (System.nanoTime() - startNanos) / 1_000_000_000.0);
                        double mbPerSec = (bytesNow / (1024.0 * 1024.0)) / elapsedSec;
                        progress.onPhase("Descargando y descifrando mods en RAM...", Math.min(97, pct));
                        progress.onDetail(String.format(
                                Locale.US,
                                "%d / %d mods • %.1f MB/s • Zero-Disk",
                                done, totalMods, mbPerSec
                        ));
                        return paths;
                    } finally {
                        GuardCrypto.wipe(jarBytes);
                    }
                }));
            }

            for (Future<List<Path>> f : futures) {
                try {
                    mounted.addAll(f.get());
                } catch (ExecutionException e) {
                    Throwable cause = e.getCause();
                    String msg = (cause != null && cause.getMessage() != null)
                            ? cause.getMessage()
                            : "Error descargando o verificando un mod del modpack.";
                    boolean fatal = !(cause instanceof GuardApiClient.GuardApiException apiEx) || apiEx.isFatal();
                    InMemoryModVault.wipeAndReset();
                    GuardLog.error(msg);
                    com.google.gson.JsonObject details = new com.google.gson.JsonObject();
                    details.addProperty("fatal", fatal);
                    if (cause != null) {
                        details.addProperty("exception", cause.getClass().getSimpleName());
                    }
                    GuardApiClient.reportEventSync(session, "error", "preload_error", msg, details);
                    return new BootstrapResult(
                            fatal ? Status.FAILED_FATAL : Status.FAILED_NETWORK,
                            config, session, manifest, List.of(), msg, false
                    );
                }
            }

            try {
                mounted.addAll(InMemoryModVault.resolvePendingForgeJarJars(loaderName));
            } catch (IOException e) {
                InMemoryModVault.wipeAndReset();
                String msg = "Error resolviendo dependencias anidadas (JarJar) en memoria.";
                GuardLog.error(msg);
                com.google.gson.JsonObject details = new com.google.gson.JsonObject();
                details.addProperty("exception", e.getClass().getSimpleName());
                if (e.getMessage() != null) details.addProperty("cause", e.getMessage());
                GuardApiClient.reportEventSync(session, "error", "preload_error", msg, details);
                return new BootstrapResult(Status.FAILED_FATAL, config, session, manifest, List.of(), msg, false);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            InMemoryModVault.wipeAndReset();
            return new BootstrapResult(Status.FAILED_NETWORK, config, session, manifest, List.of(), "Carga de mods interrumpida.", false);
        } finally {
            pool.shutdownNow();
        }

        GuardLog.info("Entorno seguro listo: " + totalMods + " mod(s) montados en RAM (0 archivos escritos en disco).");
        return new BootstrapResult(
                Status.READY,
                config,
                session,
                manifest,
                Collections.unmodifiableList(mounted),
                null,
                false
        );
    }

    private static String showErrorModal(
            GuardSplashScreen splash,
            String title,
            String message,
            boolean isError,
            boolean allowRetry,
            GuardManifest.BrandingInfo branding
    ) {
        String discordUrl = branding != null ? branding.discordUrl() : null;
        while (true) {
            List<GuardSplashScreen.ModalAction> actions = new ArrayList<>();
            if (discordUrl != null && !discordUrl.isBlank()) {
                actions.add(new GuardSplashScreen.ModalAction("discord", "Soporte", false));
            }
            if (allowRetry) {
                actions.add(new GuardSplashScreen.ModalAction("retry", "Reintentar", true));
                actions.add(new GuardSplashScreen.ModalAction("close", "Cerrar", false));
            } else {
                actions.add(new GuardSplashScreen.ModalAction("close", "Cerrar", true));
            }

            String choice = splash.showModalBlocking(title, message, isError, actions);
            if ("discord".equals(choice)) {
                GuardSplashScreen.openUrlSafely(discordUrl);
                continue;
            }
            return choice;
        }
    }

    private static void sleepQuietly(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void cleanupLegacyTempDirs() {
        String tmp = System.getProperty("java.io.tmpdir");
        if (tmp == null || tmp.isBlank()) return;
        Path base = Path.of(tmp);
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(base, "xplixguard-*")) {
            for (Path leftover : stream) {
                try (var walk = Files.walk(leftover)) {
                    walk.sorted((a, b) -> b.getNameCount() - a.getNameCount())
                            .forEach(p -> {
                                try {
                                    Files.deleteIfExists(p);
                                } catch (IOException ignored) {
                                }
                            });
                } catch (IOException ignored) {
                }
            }
        } catch (IOException ignored) {
        }
    }
}
