package xplix.adrian.core.memory;

import xplix.adrian.core.logging.GuardLog;

import java.io.ByteArrayInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * {@link URLStreamHandler} para {@code xplixmem://} que permite a {@code URLClassLoader}
 * y {@code KnotClassLoader} cargar clases y recursos directamente desde la memoria RAM.
 */
public final class XplixMemoryUrlStreamHandler extends URLStreamHandler {
    private static final AtomicBoolean REGISTERED = new AtomicBoolean(false);

    public static void ensureRegistered() throws IOException {
        if (canResolveScheme()) {
            REGISTERED.set(true);
            return;
        }
        if (REGISTERED.compareAndSet(false, true)) {
            try {
                URL.setURLStreamHandlerFactory(protocol ->
                        XplixMemoryFileSystemProvider.SCHEME.equalsIgnoreCase(protocol)
                                ? new XplixMemoryUrlStreamHandler()
                                : null
                );
            } catch (Error e) {
                GuardLog.warn("URLStreamHandlerFactory ya estaba registrada por otro componente.");
            }
        }
        if (!canResolveScheme()) {
            throw new IOException("No se pudo registrar el protocolo en memoria xplixmem:// en esta JVM.");
        }
    }

    private static boolean canResolveScheme() {
        try {
            new URI(XplixMemoryFileSystemProvider.SCHEME, "", "/", null, null).toURL();
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    protected URLConnection openConnection(URL u) {
        return new XplixMemoryUrlConnection(u);
    }

    private static final class XplixMemoryUrlConnection extends URLConnection {
        private byte[] resolvedBytes;

        XplixMemoryUrlConnection(URL url) {
            super(url);
        }

        @Override
        public void connect() throws IOException {
            if (connected) return;
            String decodedPath = decodeUrlPath(url);
            String clean = XplixMemoryFileSystem.stripTrailingSlash(decodedPath);
            XplixMemoryFileSystem fs = XplixMemoryFileSystem.shared();

            byte[] fileBytes = fs.getFileBytes(clean);
            if (fileBytes != null) {
                this.resolvedBytes = fileBytes;
                this.connected = true;
                return;
            }

            Set<String> children = fs.listChildren(clean);
            if (children != null && !"/".equals(clean) && !"/m".equals(clean)) {
                String listing = String.join("\n", children);
                this.resolvedBytes = listing.getBytes(StandardCharsets.UTF_8);
                this.connected = true;
                return;
            }

            throw new FileNotFoundException(clean);
        }

        @Override
        public InputStream getInputStream() throws IOException {
            connect();
            return new ByteArrayInputStream(resolvedBytes);
        }

        @Override
        public long getContentLengthLong() {
            try {
                connect();
                return resolvedBytes.length;
            } catch (IOException e) {
                return -1L;
            }
        }

        @Override
        public int getContentLength() {
            long len = getContentLengthLong();
            return (len < 0 || len > Integer.MAX_VALUE) ? -1 : (int) len;
        }

        @Override
        public String getContentType() {
            String path = url.getPath();
            if (path == null) return "application/octet-stream";
            String lower = path.toLowerCase();
            if (lower.endsWith(".json") || lower.endsWith(".mcmeta")) return "application/json";
            if (lower.endsWith(".png")) return "image/png";
            if (lower.endsWith(".ogg")) return "audio/ogg";
            if (lower.endsWith(".txt") || lower.endsWith(".properties") || lower.endsWith(".cfg")) return "text/plain";
            return "application/octet-stream";
        }

        private static String decodeUrlPath(URL u) {
            try {
                String p = u.toURI().getPath();
                return (p == null || p.isEmpty()) ? "/" : p;
            } catch (URISyntaxException e) {
                String raw = u.getPath();
                return (raw == null || raw.isEmpty()) ? "/" : raw;
            }
        }
    }
}
