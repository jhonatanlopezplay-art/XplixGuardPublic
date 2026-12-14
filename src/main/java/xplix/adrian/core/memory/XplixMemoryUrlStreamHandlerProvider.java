package xplix.adrian.core.memory;

import java.net.URLStreamHandler;
import java.net.spi.URLStreamHandlerProvider;

public final class XplixMemoryUrlStreamHandlerProvider extends URLStreamHandlerProvider {
    @Override
    public URLStreamHandler createURLStreamHandler(String protocol) {
        if (XplixMemoryFileSystemProvider.SCHEME.equalsIgnoreCase(protocol)) {
            return new XplixMemoryUrlStreamHandler();
        }
        return null;
    }
}
