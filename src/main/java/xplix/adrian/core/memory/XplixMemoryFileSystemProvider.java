package xplix.adrian.core.memory;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.net.URI;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.AccessMode;
import java.nio.file.CopyOption;
import java.nio.file.DirectoryStream;
import java.nio.file.FileStore;
import java.nio.file.FileSystem;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.ProviderMismatchException;
import java.nio.file.ReadOnlyFileSystemException;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileAttributeView;
import java.nio.file.attribute.FileTime;
import java.nio.file.spi.FileSystemProvider;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class XplixMemoryFileSystemProvider extends FileSystemProvider {
    public static final String SCHEME = "xplixmem";
    static final XplixMemoryFileSystemProvider INSTANCE = new XplixMemoryFileSystemProvider();

    public XplixMemoryFileSystemProvider() {
    }

    public static synchronized boolean ensureInstalled() {
        try {
            List<FileSystemProvider> current = FileSystemProvider.installedProviders();
            for (FileSystemProvider p : current) {
                if (SCHEME.equalsIgnoreCase(p.getScheme())) {
                    return true;
                }
            }

            List<FileSystemProvider> updated = new ArrayList<>(current.size() + 1);
            updated.addAll(current);
            updated.add(INSTANCE);
            List<FileSystemProvider> immutable = Collections.unmodifiableList(updated);

            Field field = FileSystemProvider.class.getDeclaredField("installedProviders");
            try {
                field.setAccessible(true);
                field.set(null, immutable);
                return isSchemeInstalled();
            } catch (Throwable reflectionDenied) {
                Class<?> unsafeClass = Class.forName("sun.misc.Unsafe");
                Field theUnsafeField = unsafeClass.getDeclaredField("theUnsafe");
                theUnsafeField.setAccessible(true);
                Object unsafe = theUnsafeField.get(null);
                Object base = unsafeClass.getMethod("staticFieldBase", Field.class).invoke(unsafe, field);
                long offset = (Long) unsafeClass.getMethod("staticFieldOffset", Field.class).invoke(unsafe, field);
                unsafeClass.getMethod("putObjectVolatile", Object.class, long.class, Object.class)
                        .invoke(unsafe, base, offset, immutable);
                return isSchemeInstalled();
            }
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean isSchemeInstalled() {
        for (FileSystemProvider p : FileSystemProvider.installedProviders()) {
            if (SCHEME.equalsIgnoreCase(p.getScheme())) {
                return true;
            }
        }
        return false;
    }

    @Override
    public String getScheme() {
        return SCHEME;
    }

    @Override
    public FileSystem newFileSystem(URI uri, Map<String, ?> env) {
        checkScheme(uri);
        return XplixMemoryFileSystem.SHARED;
    }

    @Override
    public FileSystem getFileSystem(URI uri) {
        checkScheme(uri);
        return XplixMemoryFileSystem.SHARED;
    }

    @Override
    public Path getPath(URI uri) {
        checkScheme(uri);
        String p = uri.getPath();
        if (p == null || p.isEmpty()) {
            p = "/";
        }
        return XplixMemoryFileSystem.SHARED.getPath(XplixMemoryFileSystem.stripTrailingSlash(p));
    }

    @Override
    public InputStream newInputStream(Path path, OpenOption... options) throws IOException {
        for (OpenOption opt : options) {
            if (opt == StandardOpenOption.WRITE || opt == StandardOpenOption.APPEND || opt == StandardOpenOption.CREATE) {
                throw new ReadOnlyFileSystemException();
            }
        }
        XplixMemoryPath mp = toMemoryPath(path);
        String abs = mp.toNormalizedAbsoluteString();
        byte[] data = XplixMemoryFileSystem.SHARED.getFileBytes(abs);
        if (data == null) {
            throw new NoSuchFileException(abs);
        }
        return new ByteArrayInputStream(data);
    }

    @Override
    public SeekableByteChannel newByteChannel(Path path, Set<? extends OpenOption> options, FileAttribute<?>... attrs) throws IOException {
        if (options != null) {
            for (OpenOption opt : options) {
                if (opt == StandardOpenOption.WRITE || opt == StandardOpenOption.APPEND
                        || opt == StandardOpenOption.CREATE || opt == StandardOpenOption.CREATE_NEW
                        || opt == StandardOpenOption.TRUNCATE_EXISTING) {
                    throw new ReadOnlyFileSystemException();
                }
            }
        }
        XplixMemoryPath mp = toMemoryPath(path);
        return XplixMemoryFileSystem.SHARED.newReadOnlyByteChannel(mp.toNormalizedAbsoluteString());
    }

    @Override
    public DirectoryStream<Path> newDirectoryStream(Path dir, DirectoryStream.Filter<? super Path> filter) throws IOException {
        XplixMemoryPath mp = toMemoryPath(dir);
        String abs = mp.toNormalizedAbsoluteString();
        if ("/".equals(abs) || "/m".equals(abs)) {
            throw new AccessDeniedException(abs);
        }
        Set<String> children = XplixMemoryFileSystem.SHARED.listChildren(abs);
        if (children == null) {
            if (XplixMemoryFileSystem.SHARED.isRegularFile(abs)) {
                throw new NotDirectoryException(abs);
            }
            throw new NoSuchFileException(abs);
        }

        List<Path> matched = new ArrayList<>(children.size());
        for (String name : children) {
            Path child = mp.resolve(name);
            if (filter == null || filter.accept(child)) {
                matched.add(child);
            }
        }
        return new DirectoryStream<>() {
            private boolean closed = false;
            @Override
            public Iterator<Path> iterator() {
                if (closed) throw new IllegalStateException("DirectoryStream cerrado");
                return matched.iterator();
            }
            @Override
            public void close() {
                closed = true;
            }
        };
    }

    @Override
    public void createDirectory(Path dir, FileAttribute<?>... attrs) {
        throw new ReadOnlyFileSystemException();
    }

    @Override
    public void delete(Path path) {
        throw new ReadOnlyFileSystemException();
    }

    @Override
    public void copy(Path source, Path target, CopyOption... options) {
        throw new ReadOnlyFileSystemException();
    }

    @Override
    public void move(Path source, Path target, CopyOption... options) {
        throw new ReadOnlyFileSystemException();
    }

    @Override
    public boolean isSameFile(Path path, Path path2) {
        if (path == path2) return true;
        if (!(path instanceof XplixMemoryPath a) || !(path2 instanceof XplixMemoryPath b)) return false;
        return a.toNormalizedAbsoluteString().equals(b.toNormalizedAbsoluteString());
    }

    @Override
    public boolean isHidden(Path path) {
        return false;
    }

    @Override
    public FileStore getFileStore(Path path) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void checkAccess(Path path, AccessMode... modes) throws IOException {
        XplixMemoryPath mp = toMemoryPath(path);
        String abs = mp.toNormalizedAbsoluteString();
        if (!XplixMemoryFileSystem.SHARED.exists(abs)) {
            throw new NoSuchFileException(abs);
        }
        if (modes != null) {
            for (AccessMode mode : modes) {
                if (mode == AccessMode.WRITE) {
                    throw new AccessDeniedException(abs);
                }
            }
        }
    }

    @Override
    @SuppressWarnings("unchecked")
    public <V extends FileAttributeView> V getFileAttributeView(Path path, Class<V> type, LinkOption... options) {
        if (type == BasicFileAttributeView.class) {
            XplixMemoryPath mp = toMemoryPath(path);
            return (V) new BasicFileAttributeView() {
                @Override public String name() { return "basic"; }
                @Override public BasicFileAttributes readAttributes() throws IOException {
                    return XplixMemoryFileSystem.SHARED.readAttributes(mp.toNormalizedAbsoluteString());
                }
                @Override public void setTimes(FileTime m, FileTime a, FileTime c) {
                    throw new ReadOnlyFileSystemException();
                }
            };
        }
        return null;
    }

    @Override
    @SuppressWarnings("unchecked")
    public <A extends BasicFileAttributes> A readAttributes(Path path, Class<A> type, LinkOption... options) throws IOException {
        if (type != BasicFileAttributes.class) {
            throw new UnsupportedOperationException("Tipo de atributos no soportado: " + type.getName());
        }
        XplixMemoryPath mp = toMemoryPath(path);
        return (A) XplixMemoryFileSystem.SHARED.readAttributes(mp.toNormalizedAbsoluteString());
    }

    @Override
    public Map<String, Object> readAttributes(Path path, String attributes, LinkOption... options) throws IOException {
        XplixMemoryPath mp = toMemoryPath(path);
        BasicFileAttributes attrs = XplixMemoryFileSystem.SHARED.readAttributes(mp.toNormalizedAbsoluteString());

        String spec = attributes;
        int colon = attributes.indexOf(':');
        if (colon >= 0) {
            String view = attributes.substring(0, colon);
            if (!"basic".equals(view)) {
                throw new UnsupportedOperationException("Vista no soportada: " + view);
            }
            spec = attributes.substring(colon + 1);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        boolean all = "*".equals(spec);
        Set<String> requested = all ? Set.of() : Set.of(spec.split(","));
        if (all || requested.contains("isDirectory")) out.put("isDirectory", attrs.isDirectory());
        if (all || requested.contains("isRegularFile")) out.put("isRegularFile", attrs.isRegularFile());
        if (all || requested.contains("isSymbolicLink")) out.put("isSymbolicLink", attrs.isSymbolicLink());
        if (all || requested.contains("isOther")) out.put("isOther", attrs.isOther());
        if (all || requested.contains("size")) out.put("size", attrs.size());
        if (all || requested.contains("creationTime")) out.put("creationTime", attrs.creationTime());
        if (all || requested.contains("lastModifiedTime")) out.put("lastModifiedTime", attrs.lastModifiedTime());
        if (all || requested.contains("lastAccessTime")) out.put("lastAccessTime", attrs.lastAccessTime());
        if (all || requested.contains("fileKey")) out.put("fileKey", attrs.fileKey());
        return out;
    }

    @Override
    public void setAttribute(Path path, String attribute, Object value, LinkOption... options) {
        throw new ReadOnlyFileSystemException();
    }

    private static void checkScheme(URI uri) {
        if (uri == null || !SCHEME.equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("Esquema URI inválido para XplixMemoryFileSystemProvider");
        }
    }

    private static XplixMemoryPath toMemoryPath(Path path) {
        if (!(path instanceof XplixMemoryPath mp)) {
            throw new ProviderMismatchException("Se esperaba XplixMemoryPath");
        }
        return mp;
    }
}
