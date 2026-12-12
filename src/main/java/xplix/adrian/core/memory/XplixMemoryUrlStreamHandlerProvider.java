package xplix.adrian.core.memory;

import java.net.URLStreamHandler;
import java.net.spi.URLStreamHandlerProvider;

/**
 * Proveedor SPI de {@link URLStreamHandler} para el protocolo {@code xplixmem://}.
 * Registrado vía {@code META-INF/services/java.net.spi.URLStreamHandlerProvider}.
 */
public final class XplixMemoryUrlStreamHandlerProvider extends URLStreamHandlerProvider {
    @Override
    public URLStreamHandler createURLStreamHandler(String protocol) {
        if (XplixMemoryFileSystemProvider.SCHEME.equalsIgnoreCase(protocol)) {
            return new XplixMemoryUrlStreamHandler();
        }
        return null;
    }
}
