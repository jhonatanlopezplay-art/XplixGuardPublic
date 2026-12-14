package xplix.adrian.adapter.neoforge.runtime;

import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.ModContainer;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLEnvironment;
import xplix.adrian.core.logging.GuardLog;

@Mod(XplixGuardNeoForgeMod.MOD_ID)
public final class XplixGuardNeoForgeMod {
    public static final String MOD_ID = "xplixguard";

    public XplixGuardNeoForgeMod(IEventBus modEventBus, ModContainer modContainer) {
        if (!FMLEnvironment.dist.isClient()) {
            XplixGuardNeoForgeNetwork.initServerConfig();
        }
        XplixGuardNeoForgeNetwork.register(modEventBus);

        if (FMLEnvironment.dist.isClient()) {
            XplixGuardNeoForgeClient.init(modEventBus);
        }
        GuardLog.info("XplixGuard NeoForge 1.21.1 inicializado.");
    }
}
