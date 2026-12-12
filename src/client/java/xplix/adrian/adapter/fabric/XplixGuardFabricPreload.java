package xplix.adrian.adapter.fabric;

import net.fabricmc.api.EnvType;
import net.fabricmc.loader.api.FabricLoader;
import settingdust.preloading_tricks.api.PreloadingEntrypoint;
import settingdust.preloading_tricks.api.PreloadingTricksCallbacks;
import xplix.adrian.core.GuardBootstrap;
import xplix.adrian.core.logging.GuardLog;

import java.nio.file.Path;

/**
 * Adaptador de precarga para Fabric (vía PreloadingTricks).
 * Toda la lógica criptográfica y de bóveda en memoria vive en {@code xplix.adrian.core},
 * dejando este adaptador liviano para poder replicarlo en Forge y NeoForge.
 */
public final class XplixGuardFabricPreload implements PreloadingEntrypoint {

    public XplixGuardFabricPreload() {
        if (FabricLoader.getInstance().getEnvironmentType() != EnvType.CLIENT) {
            return;
        }

        PreloadingTricksCallbacks.COLLECT_MOD_CANDIDATES.register(manager -> {
            Path gameDir = FabricLoader.getInstance().getGameDir();
            String mcVersion = FabricLoader.getInstance()
                    .getModContainer("minecraft")
                    .map(c -> c.getMetadata().getVersion().getFriendlyString())
                    .orElse("unknown");

            GuardBootstrap.BootstrapResult result = GuardBootstrap.runPreload(gameDir, "fabric", mcVersion);
            if (result.status() == GuardBootstrap.Status.READY && !result.mountedPaths().isEmpty()) {
                manager.addAll(result.mountedPaths());
                GuardLog.info("Candidatos en memoria registrados en Fabric (" + result.mountedPaths().size() + ").");
            }
        });
    }
}
