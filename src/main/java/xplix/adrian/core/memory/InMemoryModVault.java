package xplix.adrian.core.memory;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import xplix.adrian.core.crypto.GuardCrypto;
import xplix.adrian.core.logging.GuardLog;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;


public final class InMemoryModVault {
    private static final Gson GSON = new Gson();
    private static final SecureRandom RNG = new SecureRandom();
    private static final int MAX_NESTED_DEPTH = 4;
    private static final int MAX_ENTRIES_PER_MOD = 30_000;
    private static final long MAX_UNPACKED_BYTES_PER_MOD = 512L * 1024L * 1024L; // 512 MiB

    private static final Set<Path> AUTHORIZED_ROOTS = ConcurrentHashMap.newKeySet();
    private static final AtomicBoolean SHUTDOWN_HOOK_REGISTERED = new AtomicBoolean(false);

    private InMemoryModVault() {}

    public static void initialize() throws IOException {
        initialize(true);
    }

    public static void initialize(boolean requireUrlProtocol) throws IOException {
        XplixMemoryFileSystemProvider.ensureInstalled();
        if (requireUrlProtocol) {
            XplixMemoryUrlStreamHandler.ensureRegistered();
        } else {
            XplixMemoryUrlStreamHandler.tryRegister();
        }
        if (SHUTDOWN_HOOK_REGISTERED.compareAndSet(false, true)) {
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                AUTHORIZED_ROOTS.clear();
                XplixMemoryFileSystem.shared().wipeAll();
            }, "xplixguard-vault-wipe"));
        }
    }

    public static List<Path> mountJarBytes(byte[] jarBytes) throws IOException {
        initialize(false);
        List<Path> mountedRoots = new ArrayList<>();
        mountRecursive(jarBytes, null, 0, mountedRoots);
        return Collections.unmodifiableList(mountedRoots);
    }

    private static void mountRecursive(
            byte[] jarBytes,
            String syntheticFallbackId,
            int depth,
            List<Path> mountedRoots
    ) throws IOException {
        if (depth > MAX_NESTED_DEPTH) {
            GuardLog.warn("Profundidad máxima de JAR anidado alcanzada; se omite nivel adicional.");
            return;
        }

        XplixMemoryFileSystem fs = XplixMemoryFileSystem.shared();
        String opaqueId = nextOpaqueId();
        String rootStr = "/m/" + opaqueId;
        fs.putDirectory(rootStr);

        int entryCount = 0;
        long totalUnpacked = 0;

        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(jarBytes))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                entryCount++;
                if (entryCount > MAX_ENTRIES_PER_MOD) {
                    throw new IOException("El archivo JAR excede el número máximo permitido de entradas.");
                }

                String sanitized = sanitizeZipEntryName(entry.getName());
                if (sanitized == null || sanitized.isEmpty()) {
                    continue;
                }

                String fullPath = rootStr + "/" + sanitized;
                if (entry.isDirectory()) {
                    fs.putDirectory(fullPath);
                } else {
                    byte[] content = zis.readAllBytes();
                    totalUnpacked += content.length;
                    if (totalUnpacked > MAX_UNPACKED_BYTES_PER_MOD) {
                        GuardCrypto.wipe(content);
                        throw new IOException("El archivo JAR excede el tamaño máximo permitido al descomprimir.");
                    }
                    fs.putFile(fullPath, content);
                }
            }
        }

        String metadataPath = rootStr + "/fabric.mod.json";
        byte[] metadataBytes = fs.getFileBytes(metadataPath);
        if (metadataBytes == null && syntheticFallbackId != null) {
            JsonObject synthetic = new JsonObject();
            synthetic.addProperty("schemaVersion", 1);
            synthetic.addProperty("id", syntheticFallbackId);
            synthetic.addProperty("version", "1.0.0");
            JsonObject custom = new JsonObject();
            custom.addProperty("fabric-loom:generated", true);
            synthetic.add("custom", custom);
            byte[] synBytes = GSON.toJson(synthetic).getBytes(StandardCharsets.UTF_8);
            fs.putFile(metadataPath, synBytes);
            metadataBytes = synBytes;
        }

        Path rootPath = fs.getPath(rootStr).toAbsolutePath().normalize();
        AUTHORIZED_ROOTS.add(rootPath);
        mountedRoots.add(rootPath);

        if (metadataBytes != null) {
            unpackNestedFabricJars(fs, rootStr, metadataBytes, depth, mountedRoots);
        }
        unpackNestedForgeJarJars(fs, rootStr, depth, mountedRoots);
    }

    private static void unpackNestedForgeJarJars(
            XplixMemoryFileSystem fs,
            String rootStr,
            int depth,
            List<Path> mountedRoots
    ) {
        String jarJarMetaPath = rootStr + "/META-INF/jarjar/metadata.json";
        byte[] jarJarMetaBytes = fs.getFileBytes(jarJarMetaPath);
        if (jarJarMetaBytes == null) {
            return;
        }

        JsonObject meta;
        try {
            meta = GSON.fromJson(new String(jarJarMetaBytes, StandardCharsets.UTF_8), JsonObject.class);
        } catch (Exception e) {
            return;
        }
        if (meta == null || !meta.has("jars") || !meta.get("jars").isJsonArray()) {
            return;
        }

        JsonArray jars = meta.getAsJsonArray("jars");
        for (JsonElement elem : jars) {
            if (!elem.isJsonObject()) continue;
            JsonObject jarObj = elem.getAsJsonObject();
            if (!jarObj.has("path") || !jarObj.get("path").isJsonPrimitive()) continue;

            String nestedRel = sanitizeZipEntryName(jarObj.get("path").getAsString());
            if (nestedRel == null || nestedRel.isEmpty()) continue;

            String nestedFullPath = rootStr + "/" + nestedRel;
            byte[] nestedBytes = fs.getFileBytes(nestedFullPath);
            if (nestedBytes == null) continue;

            byte[] copy = nestedBytes.clone();
            fs.removeFile(nestedFullPath);
            try {
                mountRecursive(copy, null, depth + 1, mountedRoots);
            } catch (IOException e) {
                GuardLog.warn("No se pudo montar un JAR anidado (JarJar) en memoria.");
            } finally {
                GuardCrypto.wipe(copy);
            }
        }
        fs.removeFile(jarJarMetaPath);
    }

    private static void unpackNestedFabricJars(
            XplixMemoryFileSystem fs,
            String rootStr,
            byte[] metadataBytes,
            int depth,
            List<Path> mountedRoots
    ) {
        JsonObject meta;
        try {
            meta = GSON.fromJson(new String(metadataBytes, StandardCharsets.UTF_8), JsonObject.class);
        } catch (Exception e) {
            return;
        }
        if (meta == null || !meta.has("jars") || !meta.get("jars").isJsonArray()) {
            return;
        }

        JsonArray jars = meta.getAsJsonArray("jars");
        int idx = 0;
        for (JsonElement elem : jars) {
            if (!elem.isJsonObject()) continue;
            JsonObject jarObj = elem.getAsJsonObject();
            if (!jarObj.has("file") || !jarObj.get("file").isJsonPrimitive()) continue;

            String nestedRel = sanitizeZipEntryName(jarObj.get("file").getAsString());
            if (nestedRel == null || nestedRel.isEmpty()) continue;

            String nestedFullPath = rootStr + "/" + nestedRel;
            byte[] nestedBytes = fs.getFileBytes(nestedFullPath);
            if (nestedBytes == null) continue;

            byte[] copy = nestedBytes.clone();
            fs.removeFile(nestedFullPath);
            try {
                String fallbackId = deriveSyntheticModId(nestedRel, idx++);
                mountRecursive(copy, fallbackId, depth + 1, mountedRoots);
            } catch (IOException e) {
                GuardLog.warn("No se pudo montar un JAR anidado en memoria.");
            } finally {
                GuardCrypto.wipe(copy);
            }
        }
    }

    private static String deriveSyntheticModId(String nestedRel, int index) {
        String fileName = nestedRel.contains("/") ? nestedRel.substring(nestedRel.lastIndexOf('/') + 1) : nestedRel;
        if (fileName.toLowerCase(Locale.ROOT).endsWith(".jar")) {
            fileName = fileName.substring(0, fileName.length() - 4);
        }
        String sanitized = fileName.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9_\\-]", "_");
        if (sanitized.isEmpty() || !Character.isLetter(sanitized.charAt(0))) {
            sanitized = "lib_" + sanitized;
        }
        if (sanitized.length() > 48) {
            sanitized = sanitized.substring(0, 48);
        }
        return sanitized + "_" + index;
    }

    private static String sanitizeZipEntryName(String rawName) {
        if (rawName == null || rawName.indexOf('\0') >= 0) {
            return null;
        }
        String normalized = rawName.replace('\\', '/');
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        while (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        if (normalized.isEmpty()) {
            return "";
        }
        for (String segment : normalized.split("/")) {
            if ("..".equals(segment) || ".".equals(segment) || segment.isEmpty()) {
                return null;
            }
        }
        return normalized;
    }

    private static String nextOpaqueId() {
        byte[] rnd = new byte[8];
        RNG.nextBytes(rnd);
        return "m" + HexFormat.of().formatHex(rnd);
    }

    public static boolean isAuthorizedOrigin(Path originPath) {
        if (originPath == null) return false;
        if (originPath.getFileSystem() != XplixMemoryFileSystem.shared()) {
            return false;
        }
        Path normalized = originPath.toAbsolutePath().normalize();
        if (AUTHORIZED_ROOTS.contains(normalized)) {
            return true;
        }
        for (Path root : AUTHORIZED_ROOTS) {
            if (normalized.startsWith(root)) {
                return true;
            }
        }
        return false;
    }

    public static Set<Path> getAuthorizedRoots() {
        return Collections.unmodifiableSet(AUTHORIZED_ROOTS);
    }

    public static void wipeAndReset() {
        AUTHORIZED_ROOTS.clear();
        XplixMemoryFileSystem.shared().wipeAll();
    }
}
