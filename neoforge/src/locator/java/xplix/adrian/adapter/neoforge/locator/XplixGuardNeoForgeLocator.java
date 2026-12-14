package xplix.adrian.adapter.neoforge.locator;

import cpw.mods.jarhandling.SecureJar;
import net.neoforged.fml.loading.FMLEnvironment;
import net.neoforged.fml.loading.FMLLoader;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.fml.loading.moddiscovery.readers.JarModsDotTomlModFileReader;
import net.neoforged.neoforgespi.ILaunchContext;
import net.neoforged.neoforgespi.locating.IDiscoveryPipeline;
import net.neoforged.neoforgespi.locating.IModFile;
import net.neoforged.neoforgespi.locating.IModFileCandidateLocator;
import net.neoforged.neoforgespi.locating.IncompatibleFileReporting;
import net.neoforged.neoforgespi.locating.ModFileDiscoveryAttributes;
import xplix.adrian.core.GuardBootstrap;
import xplix.adrian.core.logging.GuardLog;
import xplix.adrian.core.memory.InMemoryModVault;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

public final class XplixGuardNeoForgeLocator implements IModFileCandidateLocator {
    private static final String EMBEDDED_RUNTIME_UNIVERSAL = "/META-INF/xplixguard-neoforge-runtime.jar";
    private static final String EMBEDDED_RUNTIME_STANDALONE = "/META-INF/xplixguard-runtime.jar";

    @Override
    public int getPriority() {
        return DEFAULT_PRIORITY;
    }

    @Override
    public String toString() {
        return "XplixGuardNeoForgeLocator";
    }

    @Override
    public void findCandidates(ILaunchContext context, IDiscoveryPipeline pipeline) {
        ModFileDiscoveryAttributes attrs = ModFileDiscoveryAttributes.DEFAULT.withLocator(this);

        mountEmbeddedRuntime(pipeline, attrs);

        if (!FMLEnvironment.dist.isClient()) {
            return;
        }

        String mcVersion = resolveMcVersion();
        Path gameDir = FMLPaths.GAMEDIR.get();
        GuardBootstrap.BootstrapResult result = GuardBootstrap.runPreload(gameDir, "neoforge", mcVersion);

        if (result.modalAlreadyHandled() && (result.status() == GuardBootstrap.Status.FAILED_FATAL
                || (result.status() == GuardBootstrap.Status.FAILED_NETWORK
                && (result.manifest() == null || result.manifest().strictOnline())))) {
            InMemoryModVault.wipeAndReset();
            System.exit(1);
            return;
        }

        if (result.status() == GuardBootstrap.Status.READY && !result.mountedPaths().isEmpty()) {
            int count = 0;
            for (Path root : result.mountedPaths()) {
                if (registerInMemoryRoot(pipeline, attrs, root)) {
                    count++;
                } else {
                    GuardLog.warn("Un recurso montado en memoria no fue reconocido como mod/librería NeoForge válida.");
                }
            }
            GuardLog.info("Candidatos en memoria registrados en NeoForge (" + count + ").");
        }
    }

    private static String resolveMcVersion() {
        try {
            if (FMLLoader.versionInfo() != null && FMLLoader.versionInfo().mcVersion() != null) {
                return FMLLoader.versionInfo().mcVersion();
            }
        } catch (Throwable ignored) {
        }
        return "1.21.1";
    }

    private void mountEmbeddedRuntime(IDiscoveryPipeline pipeline, ModFileDiscoveryAttributes attrs) {
        InputStream raw = XplixGuardNeoForgeLocator.class.getResourceAsStream(EMBEDDED_RUNTIME_UNIVERSAL);
        if (raw == null) {
            raw = XplixGuardNeoForgeLocator.class.getResourceAsStream(EMBEDDED_RUNTIME_STANDALONE);
        }
        try (InputStream in = raw) {
            if (in == null) {
                GuardLog.error("No se encontró el runtime embebido de XplixGuard dentro del JAR.");
                return;
            }
            InMemoryModVault.initialize(false);
            byte[] runtimeBytes = in.readAllBytes();
            List<Path> roots = InMemoryModVault.mountJarBytes(runtimeBytes);
            for (Path root : roots) {
                pipeline.addPath(root, attrs, IncompatibleFileReporting.WARN_ALWAYS);
            }
        } catch (IOException e) {
            GuardLog.error("No se pudo montar el runtime interno de XplixGuard en memoria: " + e.getMessage());
        }
    }

    private static boolean registerInMemoryRoot(
            IDiscoveryPipeline pipeline,
            ModFileDiscoveryAttributes attrs,
            Path root
    ) {
        if (Files.exists(root.resolve("META-INF/neoforge.mods.toml"))) {
            Optional<IModFile> added = pipeline.addPath(root, attrs, IncompatibleFileReporting.WARN_ALWAYS);
            return added.isPresent();
        }

        Optional<IModFile> added = pipeline.addPath(root, attrs, IncompatibleFileReporting.IGNORE);
        if (added.isPresent()) {
            return true;
        }
        try {
            IModFile libFile = IModFile.create(
                    SecureJar.from(root),
                    JarModsDotTomlModFileReader::manifestParser,
                    IModFile.Type.GAMELIBRARY,
                    attrs
            );
            return pipeline.addModFile(libFile);
        } catch (Throwable t) {
            GuardLog.warn("Error registrando librería en memoria en NeoForge: " + t.getMessage());
            return false;
        }
    }
}
