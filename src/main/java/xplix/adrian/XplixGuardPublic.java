package xplix.adrian;

import net.fabricmc.api.ModInitializer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import xplix.adrian.adapter.fabric.XplixGuardFabricServer;

public class XplixGuardPublic implements ModInitializer {
	public static final String MOD_ID = "xplixguard-public";
	public static final Logger LOGGER = LoggerFactory.getLogger(MOD_ID);

	@Override
	public void onInitialize() {
		XplixGuardFabricServer.register();
		LOGGER.info("XplixGuard inicializado.");
	}
}