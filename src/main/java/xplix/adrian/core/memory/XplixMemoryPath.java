package xplix.adrian.core.memory;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.FileSystem;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.ProviderMismatchException;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.Objects;

/**
 * Implementación completa de {@link Path} respaldada por {@link XplixMemoryFileSystem}.
 * Genera URIs {@code xplixmem:///...} con barra final para directorios, de modo que
 * {@code URLClassLoader} / {@code KnotClassLoader} resuelva clases y recursos directo desde RAM.
 */
public final class XplixMemoryPath implements Path {
    private final XplixMemoryFileSystem fs;
    private final boolean absolute;
    private final String[] segments;
    private final String rawString;

    XplixMemoryPath(XplixMemoryFileSystem fs, String raw, boolean absolute) {
        this.fs = fs;
        this.absolute = absolute;
        this.segments = splitSegments(raw);
        this.rawString = buildString(absolute, this.segments);
    }

    private XplixMemoryPath(XplixMemoryFileSystem fs, boolean absolute, String[] segments) {
        this.fs = fs;
        this.absolute = absolute;
        this.segments = segments;
        this.rawString = buildString(absolute, segments);
    }

    private static String[] splitSegments(String raw) {
        if (raw == null || raw.isEmpty() || "/".equals(raw)) {
            return new String[0];
        }
        String[] parts = raw.split("/");
        List<String> nonEmpty = new ArrayList<>(parts.length);
        for (String p : parts) {
            if (!p.isEmpty()) {
                nonEmpty.add(p);
            }
        }
        return nonEmpty.toArray(String[]::new);
    }

    private static String buildString(boolean absolute, String[] segments) {
        if (segments.length == 0) {
            return absolute ? "/" : "";
        }
        String joined = String.join("/", segments);
        return absolute ? "/" + joined : joined;
    }

    String toNormalizedAbsoluteString() {
        XplixMemoryPath norm = (XplixMemoryPath) toAbsolutePath().normalize();
        return norm.rawString;
    }

    @Override
    public FileSystem getFileSystem() {
        return fs;
    }

    @Override
    public boolean isAbsolute() {
        return absolute;
    }

    @Override
    public Path getRoot() {
        return absolute ? fs.getRootPath() : null;
    }

    @Override
    public Path getFileName() {
        if (segments.length == 0) {
            return absolute ? null : this;
        }
        return new XplixMemoryPath(fs, false, new String[]{segments[segments.length - 1]});
    }

    @Override
    public Path getParent() {
        if (segments.length == 0) {
            return null;
        }
        if (segments.length == 1) {
            return absolute ? fs.getRootPath() : null;
        }
        return new XplixMemoryPath(fs, absolute, Arrays.copyOf(segments, segments.length - 1));
    }

    @Override
    public int getNameCount() {
        if (segments.length == 0) {
            return absolute ? 0 : 1;
        }
        return segments.length;
    }

    @Override
    public Path getName(int index) {
        if (segments.length == 0 && !absolute && index == 0) {
            return this;
        }
        if (index < 0 || index >= segments.length) {
            throw new IllegalArgumentException("Índice fuera de rango: " + index);
        }
        return new XplixMemoryPath(fs, false, new String[]{segments[index]});
    }

    @Override
    public Path subpath(int beginIndex, int endIndex) {
        if (segments.length == 0 && !absolute && beginIndex == 0 && endIndex == 1) {
            return this;
        }
        if (beginIndex < 0 || endIndex > segments.length || beginIndex >= endIndex) {
            throw new IllegalArgumentException("Rango inválido: " + beginIndex + ".." + endIndex);
        }
        return new XplixMemoryPath(fs, false, Arrays.copyOfRange(segments, beginIndex, endIndex));
    }

    @Override
    public boolean startsWith(Path other) {
        if (!(other instanceof XplixMemoryPath o) || o.fs != this.fs) {
            return false;
        }
        if (this.absolute != o.absolute) {
            return false;
        }
        if (o.segments.length > this.segments.length) {
            return false;
        }
        for (int i = 0; i < o.segments.length; i++) {
            if (!this.segments[i].equals(o.segments[i])) {
                return false;
            }
        }
        return true;
    }

    @Override
    public boolean endsWith(Path other) {
        if (!(other instanceof XplixMemoryPath o) || o.fs != this.fs) {
            return false;
        }
        if (o.absolute) {
            return this.absolute && Arrays.equals(this.segments, o.segments);
        }
        if (o.segments.length == 0) {
            return !this.absolute && this.segments.length == 0;
        }
        if (o.segments.length > this.segments.length) {
            return false;
        }
        int offset = this.segments.length - o.segments.length;
        for (int i = 0; i < o.segments.length; i++) {
            if (!this.segments[offset + i].equals(o.segments[i])) {
                return false;
            }
        }
        return true;
    }

    @Override
    public Path normalize() {
        Deque<String> stack = new ArrayDeque<>();
        for (String seg : segments) {
            if (".".equals(seg)) {
                continue;
            }
            if ("..".equals(seg)) {
                if (!stack.isEmpty() && !"..".equals(stack.peekLast())) {
                    stack.removeLast();
                } else if (!absolute) {
                    stack.addLast("..");
                }
            } else {
                stack.addLast(seg);
            }
        }
        return new XplixMemoryPath(fs, absolute, stack.toArray(String[]::new));
    }

    @Override
    public Path resolve(Path other) {
        XplixMemoryPath o = checkPath(other);
        if (o.absolute) {
            return o;
        }
        if (o.segments.length == 0) {
            return this;
        }
        String[] combined = new String[this.segments.length + o.segments.length];
        System.arraycopy(this.segments, 0, combined, 0, this.segments.length);
        System.arraycopy(o.segments, 0, combined, this.segments.length, o.segments.length);
        return new XplixMemoryPath(fs, this.absolute, combined);
    }

    @Override
    public Path relativize(Path other) {
        XplixMemoryPath o = checkPath(other);
        if (this.absolute != o.absolute) {
            throw new IllegalArgumentException("No se puede relativizar rutas de distinto tipo (absoluta/relativa)");
        }
        XplixMemoryPath a = (XplixMemoryPath) this.normalize();
        XplixMemoryPath b = (XplixMemoryPath) o.normalize();

        int common = 0;
        int min = Math.min(a.segments.length, b.segments.length);
        while (common < min && a.segments[common].equals(b.segments[common])) {
            common++;
        }

        List<String> result = new ArrayList<>();
        for (int i = common; i < a.segments.length; i++) {
            result.add("..");
        }
        for (int i = common; i < b.segments.length; i++) {
            result.add(b.segments[i]);
        }
        return new XplixMemoryPath(fs, false, result.toArray(String[]::new));
    }

    @Override
    public URI toUri() {
        String abs = toNormalizedAbsoluteString();
        String uriPath = abs;
        if (fs.isDirectory(abs) && !uriPath.endsWith("/")) {
            uriPath = uriPath + "/";
        }
        try {
            return new URI(XplixMemoryFileSystemProvider.SCHEME, "vault", uriPath, null, null);
        } catch (URISyntaxException e) {
            throw new IllegalStateException("No se pudo construir URI en memoria para " + abs, e);
        }
    }

    @Override
    public Path toAbsolutePath() {
        if (absolute) {
            return this;
        }
        return new XplixMemoryPath(fs, true, segments);
    }

    @Override
    public Path toRealPath(LinkOption... options) throws IOException {
        XplixMemoryPath abs = (XplixMemoryPath) toAbsolutePath().normalize();
        if (!fs.exists(abs.rawString)) {
            throw new NoSuchFileException(abs.rawString);
        }
        return abs;
    }

    @Override
    public WatchKey register(WatchService watcher, WatchEvent.Kind<?>[] events, WatchEvent.Modifier... modifiers) {
        throw new UnsupportedOperationException();
    }

    @Override
    public int compareTo(Path other) {
        XplixMemoryPath o = checkPath(other);
        return this.rawString.compareTo(o.rawString);
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (!(obj instanceof XplixMemoryPath other)) return false;
        return this.fs == other.fs
                && this.absolute == other.absolute
                && Arrays.equals(this.segments, other.segments);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(fs, absolute);
        result = 31 * result + Arrays.hashCode(segments);
        return result;
    }

    @Override
    public String toString() {
        return rawString;
    }

    private XplixMemoryPath checkPath(Path path) {
        Objects.requireNonNull(path, "path");
        if (!(path instanceof XplixMemoryPath mp) || mp.fs != this.fs) {
            throw new ProviderMismatchException("Path pertenece a otro FileSystemProvider");
        }
        return mp;
    }
}
