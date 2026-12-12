package xplix.adrian.core.memory;

import xplix.adrian.core.crypto.GuardCrypto;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.NonWritableChannelException;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileStore;
import java.nio.file.FileSystem;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.nio.file.WatchService;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.nio.file.spi.FileSystemProvider;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Sistema de archivos 100% en memoria RAM (Zero-Disk) para montar mods descifrados.
 * Los archivos existen únicamente en arrays de bytes dentro del heap de la JVM y se
 * borran con ceros al cerrar el proceso.
 */
public final class XplixMemoryFileSystem extends FileSystem {
    static final XplixMemoryFileSystem SHARED = new XplixMemoryFileSystem(XplixMemoryFileSystemProvider.INSTANCE);

    private final XplixMemoryFileSystemProvider provider;
    private final Map<String, byte[]> files = new ConcurrentHashMap<>();
    private final Map<String, Set<String>> directories = new ConcurrentHashMap<>();
    private final FileTime createdTime = FileTime.from(Instant.now());
    private final XplixMemoryPath rootPath;
    private volatile boolean open = true;

    XplixMemoryFileSystem(XplixMemoryFileSystemProvider provider) {
        this.provider = provider;
        this.rootPath = new XplixMemoryPath(this, "/", true);
        this.directories.put("/", ConcurrentHashMap.newKeySet());
    }

    public static XplixMemoryFileSystem shared() {
        return SHARED;
    }

    XplixMemoryPath getRootPath() {
        return rootPath;
    }

    void putDirectory(String normalizedAbsPath) {
        String clean = stripTrailingSlash(normalizedAbsPath);
        if ("/".equals(clean)) return;

        // Asegurar todos los directorios padre
        int idx = 1;
        String parent = "/";
        while (idx <= clean.length()) {
            int next = clean.indexOf('/', idx);
            String current = (next < 0) ? clean : clean.substring(0, next);
            String childName = current.substring(current.lastIndexOf('/') + 1);
            directories.computeIfAbsent(parent, k -> ConcurrentHashMap.newKeySet()).add(childName);
            directories.computeIfAbsent(current, k -> ConcurrentHashMap.newKeySet());
            parent = current;
            if (next < 0) break;
            idx = next + 1;
        }
    }

    void putFile(String normalizedAbsPath, byte[] data) {
        String clean = stripTrailingSlash(normalizedAbsPath);
        int lastSlash = clean.lastIndexOf('/');
        String parent = (lastSlash <= 0) ? "/" : clean.substring(0, lastSlash);
        String name = clean.substring(lastSlash + 1);
        putDirectory(parent);
        files.put(clean, data);
        directories.computeIfAbsent(parent, k -> ConcurrentHashMap.newKeySet()).add(name);
    }

    void removeFile(String normalizedAbsPath) {
        String clean = stripTrailingSlash(normalizedAbsPath);
        byte[] removed = files.remove(clean);
        GuardCrypto.wipe(removed);
        int lastSlash = clean.lastIndexOf('/');
        String parent = (lastSlash <= 0) ? "/" : clean.substring(0, lastSlash);
        String name = clean.substring(lastSlash + 1);
        Set<String> children = directories.get(parent);
        if (children != null) {
            children.remove(name);
        }
    }

    boolean exists(String normalizedAbsPath) {
        String clean = stripTrailingSlash(normalizedAbsPath);
        return files.containsKey(clean) || directories.containsKey(clean);
    }

    boolean isDirectory(String normalizedAbsPath) {
        return directories.containsKey(stripTrailingSlash(normalizedAbsPath));
    }

    boolean isRegularFile(String normalizedAbsPath) {
        return files.containsKey(stripTrailingSlash(normalizedAbsPath));
    }

    byte[] getFileBytes(String normalizedAbsPath) {
        return files.get(stripTrailingSlash(normalizedAbsPath));
    }

    Set<String> listChildren(String normalizedAbsPath) {
        Set<String> children = directories.get(stripTrailingSlash(normalizedAbsPath));
        return children == null ? null : Collections.unmodifiableSet(children);
    }

    BasicFileAttributes readAttributes(String normalizedAbsPath) throws NoSuchFileException {
        String clean = stripTrailingSlash(normalizedAbsPath);
        byte[] data = files.get(clean);
        if (data != null) {
            return new MemoryFileAttributes(clean, false, data.length, createdTime);
        }
        if (directories.containsKey(clean)) {
            return new MemoryFileAttributes(clean, true, 0L, createdTime);
        }
        throw new NoSuchFileException(clean);
    }

    SeekableByteChannel newReadOnlyByteChannel(String normalizedAbsPath) throws NoSuchFileException {
        String clean = stripTrailingSlash(normalizedAbsPath);
        byte[] data = files.get(clean);
        if (data == null) {
            throw new NoSuchFileException(clean);
        }
        return new ReadOnlyByteArrayChannel(data);
    }

    public void wipeAll() {
        for (byte[] data : files.values()) {
            GuardCrypto.wipe(data);
        }
        files.clear();
        directories.clear();
        directories.put("/", ConcurrentHashMap.newKeySet());
    }

    static String stripTrailingSlash(String path) {
        if (path == null || path.isEmpty() || "/".equals(path)) return "/";
        int end = path.length();
        while (end > 1 && path.charAt(end - 1) == '/') {
            end--;
        }
        return path.substring(0, end);
    }

    @Override
    public FileSystemProvider provider() {
        return provider;
    }

    @Override
    public void close() {
        // El sistema de archivos compartido permanece abierto durante la sesión de la JVM;
        // la limpieza real se hace en wipeAll() al salir.
    }

    @Override
    public boolean isOpen() {
        return open;
    }

    @Override
    public boolean isReadOnly() {
        return true;
    }

    @Override
    public String getSeparator() {
        return "/";
    }

    @Override
    public Iterable<Path> getRootDirectories() {
        return List.of(rootPath);
    }

    @Override
    public Iterable<FileStore> getFileStores() {
        return List.of();
    }

    @Override
    public Set<String> supportedFileAttributeViews() {
        return Set.of("basic");
    }

    @Override
    public Path getPath(String first, String... more) {
        StringBuilder sb = new StringBuilder(first == null ? "" : first);
        if (more != null) {
            for (String part : more) {
                if (part == null || part.isEmpty()) continue;
                if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '/' && !part.startsWith("/")) {
                    sb.append('/');
                }
                sb.append(part);
            }
        }
        String raw = sb.toString();
        boolean abs = raw.startsWith("/");
        return new XplixMemoryPath(this, raw, abs);
    }

    @Override
    public PathMatcher getPathMatcher(String syntaxAndPattern) {
        int colon = syntaxAndPattern.indexOf(':');
        if (colon <= 0) {
            throw new IllegalArgumentException("Patrón inválido: " + syntaxAndPattern);
        }
        String syntax = syntaxAndPattern.substring(0, colon);
        String expr = syntaxAndPattern.substring(colon + 1);
        Pattern compiled;
        if ("regex".equalsIgnoreCase(syntax)) {
            compiled = Pattern.compile(expr);
        } else if ("glob".equalsIgnoreCase(syntax)) {
            compiled = Pattern.compile(globToRegex(expr));
        } else {
            throw new UnsupportedOperationException("Sintaxis no soportada: " + syntax);
        }
        return path -> compiled.matcher(path.toString()).matches();
    }

    private static String globToRegex(String glob) {
        StringBuilder sb = new StringBuilder("^");
        int i = 0;
        while (i < glob.length()) {
            char c = glob.charAt(i);
            switch (c) {
                case '*' -> {
                    if (i + 1 < glob.length() && glob.charAt(i + 1) == '*') {
                        sb.append(".*");
                        i++;
                    } else {
                        sb.append("[^/]*");
                    }
                }
                case '?' -> sb.append("[^/]");
                case '.', '(', ')', '+', '|', '^', '$', '@', '%', '\\', '[', ']', '{', '}' -> sb.append('\\').append(c);
                default -> sb.append(c);
            }
            i++;
        }
        sb.append('$');
        return sb.toString();
    }

    @Override
    public UserPrincipalLookupService getUserPrincipalLookupService() {
        throw new UnsupportedOperationException();
    }

    @Override
    public WatchService newWatchService() {
        throw new UnsupportedOperationException();
    }

    private record MemoryFileAttributes(
            String key,
            boolean directory,
            long size,
            FileTime time
    ) implements BasicFileAttributes {
        @Override public FileTime lastModifiedTime() { return time; }
        @Override public FileTime lastAccessTime() { return time; }
        @Override public FileTime creationTime() { return time; }
        @Override public boolean isRegularFile() { return !directory; }
        @Override public boolean isDirectory() { return directory; }
        @Override public boolean isSymbolicLink() { return false; }
        @Override public boolean isOther() { return false; }
        @Override public long size() { return size; }
        @Override public Object fileKey() { return key; }
    }

    private static final class ReadOnlyByteArrayChannel implements SeekableByteChannel {
        private final byte[] data;
        private int position = 0;
        private volatile boolean open = true;

        ReadOnlyByteArrayChannel(byte[] data) {
            this.data = data;
        }

        @Override
        public synchronized int read(ByteBuffer dst) throws IOException {
            ensureOpen();
            if (position >= data.length) {
                return -1;
            }
            int remaining = data.length - position;
            int toRead = Math.min(remaining, dst.remaining());
            dst.put(data, position, toRead);
            position += toRead;
            return toRead;
        }

        @Override
        public int write(ByteBuffer src) {
            throw new NonWritableChannelException();
        }

        @Override
        public synchronized long position() throws IOException {
            ensureOpen();
            return position;
        }

        @Override
        public synchronized SeekableByteChannel position(long newPosition) throws IOException {
            ensureOpen();
            if (newPosition < 0) {
                throw new IllegalArgumentException("Posición negativa: " + newPosition);
            }
            this.position = (int) Math.min(newPosition, data.length);
            return this;
        }

        @Override
        public long size() throws IOException {
            ensureOpen();
            return data.length;
        }

        @Override
        public SeekableByteChannel truncate(long size) {
            throw new NonWritableChannelException();
        }

        @Override
        public boolean isOpen() {
            return open;
        }

        @Override
        public void close() {
            open = false;
        }

        private void ensureOpen() throws IOException {
            if (!open) {
                throw new IOException("Canal cerrado");
            }
        }
    }
}
