package xplix.adrian.adapter.forge.locator;

import net.minecraftforge.fml.loading.FMLEnvironment;
import net.minecraftforge.fml.loading.FMLLoader;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.fml.loading.moddiscovery.AbstractJarFileModLocator;
import net.minecraftforge.forgespi.locating.IModLocator;
import xplix.adrian.core.GuardBootstrap;
import xplix.adrian.core.logging.GuardLog;
import xplix.adrian.core.memory.InMemoryModVault;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

public final class XplixGuardForgeLocator extends AbstractJarFileModLocator {
    private static final String EMBEDDED_RUNTIME_UNIVERSAL = "/META-INF/xplixguard-forge-runtime.jar";
    private static final String EMBEDDED_RUNTIME_STANDALONE = "/META-INF/xplixguard-runtime.jar";
    private volatile String mcVersion = "1.20.1";

    @Override
    public String name() {
        return "xplixguard";
    }

    @Override
    public void initArguments(Map<String, ?> arguments) {
        try {
            if (FMLLoader.versionInfo() != null && FMLLoader.versionInfo().mcVersion() != null) {
                this.mcVersion = FMLLoader.versionInfo().mcVersion();
                return;
            }
        } catch (Throwable ignored) {
        }
        if (arguments != null && arguments.get("mcVersion") != null) {
            this.mcVersion = String.valueOf(arguments.get("mcVersion"));
        }
    }

    @Override
    public List<IModLocator.ModFileOrException> scanMods() {
        List<IModLocator.ModFileOrException> located = new ArrayList<>();

        mountEmbeddedRuntime(located);

        if (!FMLEnvironment.dist.isClient()) {
            return located;
        }

        Path gameDir = FMLPaths.GAMEDIR.get();
        GuardBootstrap.BootstrapResult result = GuardBootstrap.runPreload(gameDir, "forge", mcVersion);

        if (result.modalAlreadyHandled() && (result.status() == GuardBootstrap.Status.FAILED_FATAL
                || (result.status() == GuardBootstrap.Status.FAILED_NETWORK
                && (result.manifest() == null || result.manifest().strictOnline())))) {
            InMemoryModVault.wipeAndReset();
            System.exit(1);
            return located;
        }

        if (result.status() == GuardBootstrap.Status.READY && !result.mountedPaths().isEmpty()) {
            int count = 0;
            for (Path root : result.mountedPaths()) {
                boolean hasModsToml = Files.exists(root.resolve("META-INF/mods.toml"));
                boolean hasFmlType = !hasModsToml && hasManifestFmlModType(root);
                IModLocator.ModFileOrException candidate = (hasModsToml || hasFmlType)
                        ? createMod(root)
                        : createMod("GAMELIBRARY", root);
                if (candidate.file() == null && !hasModsToml && hasFmlType) {
                    candidate = createMod("GAMELIBRARY", root);
                }
                if (candidate.file() != null) {
                    located.add(candidate);
                    count++;
                } else if (candidate.ex() != null) {
                    GuardLog.warn("Un recurso montado en memoria no fue reconocido como mod Forge válido.");
                }
            }
            GuardLog.info("Candidatos en memoria registrados en Forge (" + count + ").");
        }

        return located;
    }

    private static boolean hasManifestFmlModType(Path root) {
        Path mfPath = root.resolve("META-INF/MANIFEST.MF");
        if (!Files.isRegularFile(mfPath)) {
            return false;
        }
        try (InputStream in = Files.newInputStream(mfPath)) {
            java.util.jar.Manifest mf = new java.util.jar.Manifest(in);
            String type = mf.getMainAttributes().getValue("FMLModType");
            return type != null && !type.isBlank();
        } catch (IOException e) {
            return false;
        }
    }

    @Override
    public Stream<Path> scanCandidates() {
        return Stream.empty();
    }

    private void mountEmbeddedRuntime(List<IModLocator.ModFileOrException> located) {
        InputStream raw = XplixGuardForgeLocator.class.getResourceAsStream(EMBEDDED_RUNTIME_UNIVERSAL);
        if (raw == null) {
            raw = XplixGuardForgeLocator.class.getResourceAsStream(EMBEDDED_RUNTIME_STANDALONE);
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
                IModLocator.ModFileOrException mod = createMod(root);
                if (mod.file() != null) {
                    located.add(mod);
                }
            }
        } catch (IOException e) {
            GuardLog.error("No se pudo montar el runtime interno de XplixGuard en memoria: " + e.getMessage());
        }
    }
}
