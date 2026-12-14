package xplix.adrian.adapter.forge.runtime;

import net.minecraftforge.api.distmarker.Dist;
import net.minecraftforge.fml.DistExecutor;
import net.minecraftforge.fml.common.Mod;
import net.minecraftforge.fml.loading.FMLEnvironment;
import xplix.adrian.core.logging.GuardLog;

@Mod(XplixGuardForgeMod.MOD_ID)
public final class XplixGuardForgeMod {
    public static final String MOD_ID = "xplixguard";

    public XplixGuardForgeMod() {
        if (FMLEnvironment.dist == Dist.DEDICATED_SERVER) {
            XplixGuardForgeNetwork.initServerConfig();
        }
        XplixGuardForgeNetwork.register();

        DistExecutor.unsafeRunWhenOn(Dist.CLIENT, () -> XplixGuardForgeClient::init);
        GuardLog.info("XplixGuard Forge 1.20.1 inicializado.");
    }
}
