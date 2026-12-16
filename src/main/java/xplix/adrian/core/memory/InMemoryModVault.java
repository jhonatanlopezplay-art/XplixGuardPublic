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
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.jar.Attributes;
import java.util.jar.Manifest;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;


public final class InMemoryModVault {
    private static final Gson GSON = new Gson();
    private static final SecureRandom RNG = new SecureRandom();
    private static final int MAX_NESTED_DEPTH = 4;
    private static final int MAX_ENTRIES_PER_MOD = 30_000;
    private static final long MAX_UNPACKED_BYTES_PER_MOD = 512L * 1024L * 1024L; // 512 MiB

    private static final Set<Path> AUTHORIZED_ROOTS = ConcurrentHashMap.newKeySet();
    private static final Set<String> CLAIMED_PACKAGES = ConcurrentHashMap.newKeySet();
    private static final Set<String> CLAIMED_MODULES = ConcurrentHashMap.newKeySet();
    private static final Object JARJAR_LOCK = new Object();
    private static final List<PendingJarJar> PENDING_FORGE_JARJARS = new ArrayList<>();
    private static final AtomicBoolean SHUTDOWN_HOOK_REGISTERED = new AtomicBoolean(false);

    private record PendingJarJar(
            String coordinate,
            String version,
            String automaticModuleName,
            boolean hasModDescriptor,
            Set<String> packages,
            int depth,
            int byteSize,
            byte[] jarBytes
    ) {}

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
            Runtime.getRuntime().addShutdownHook(new Thread(InMemoryModVault::wipeAndReset, "xplixguard-vault-wipe"));
        }
    }

    public static List<Path> mountJarBytes(byte[] jarBytes) throws IOException {
        return mountJarBytes(jarBytes, false);
    }

    public static List<Path> mountJarBytes(byte[] jarBytes, boolean deferNestedJarJars) throws IOException {
        initialize(false);
        List<Path> mountedRoots = new ArrayList<>();
        mountRecursive(jarBytes, null, 0, mountedRoots);
        if (!deferNestedJarJars) {
            mountedRoots.addAll(resolvePendingForgeJarJars(null));
        }
        return Collections.unmodifiableList(mountedRoots);
    }

    public static List<Path> resolvePendingForgeJarJars(String loaderName) throws IOException {
        List<PendingJarJar> initialBatch;
        synchronized (JARJAR_LOCK) {
            if (PENDING_FORGE_JARJARS.isEmpty()) {
                return List.of();
            }
            initialBatch = new ArrayList<>(PENDING_FORGE_JARJARS);
            PENDING_FORGE_JARJARS.clear();
        }

        List<PendingJarJar> allCandidates = new ArrayList<>();
        Map<PendingJarJar, Set<String>> strippedNestedPaths = new IdentityHashMap<>();
        List<Path> mountedRoots = new ArrayList<>();
        try {
            // 1. Expandir recursivamente JarJars de profundidad 2+ (ej. mixinextras-forge -> META-INF/jars/MixinExtras-*.jar)
            for (PendingJarJar item : initialBatch) {
                expandNestedJarJarTree(item, allCandidates, strippedNestedPaths);
            }

            // 2. Deduplicación nivel 1: por coordenada Maven (group:artifact), conservando la versión más alta
            Map<String, PendingJarJar> bestByCoordinate = new LinkedHashMap<>();
            List<PendingJarJar> survivors = new ArrayList<>();
            int skippedDuplicates = 0;

            for (PendingJarJar cand : allCandidates) {
                if (cand.coordinate() == null || cand.coordinate().isEmpty()) {
                    survivors.add(cand);
                    continue;
                }
                PendingJarJar existing = bestByCoordinate.get(cand.coordinate());
                if (existing == null) {
                    bestByCoordinate.put(cand.coordinate(), cand);
                } else {
                    skippedDuplicates++;
                    if (compareCandidates(cand, existing) > 0) {
                        bestByCoordinate.put(cand.coordinate(), cand);
                    }
                }
            }
            survivors.addAll(bestByCoordinate.values());

            // 3. Ordenar sobrevivientes de mayor a menor calidad/versión para deduplicación por módulo y paquetes JPMS
            survivors.sort((a, b) -> compareCandidates(b, a));

            Set<String> blockedModules = new HashSet<>(CLAIMED_MODULES);
            Set<String> blockedPackages = new HashSet<>(CLAIMED_PACKAGES);

            // NeoForge 1.21.1 ya incluye MixinExtras de forma nativa; evitar colisión de paquetes JPMS
            if ("neoforge".equalsIgnoreCase(loaderName)) {
                blockedModules.add("mixinextras.neoforge");
                blockedModules.add("MixinExtras");
                blockedModules.add("mixinextras");
                blockedModules.add("com.llamalad7.mixinextras");
                blockedPackages.add("com.llamalad7.mixinextras");
                blockedPackages.add("com.llamalad7.mixinextras.injector");
                blockedPackages.add("com.llamalad7.mixinextras.sugar");
                blockedPackages.add("com.llamalad7.mixinextras.expression");
                blockedPackages.add("com.llamalad7.mixinextras.platform.neoforge");
                blockedPackages.add("com.llamalad7.mixinextras.platform.forge");
            }

            for (PendingJarJar cand : survivors) {
                if (cand.automaticModuleName() != null && blockedModules.contains(cand.automaticModuleName())) {
                    skippedDuplicates++;
                    continue;
                }
                boolean packageCollision = false;
                for (String pkg : cand.packages()) {
                    if (blockedPackages.contains(pkg)) {
                        packageCollision = true;
                        break;
                    }
                }
                if (packageCollision) {
                    skippedDuplicates++;
                    continue;
                }

                Set<String> pathsToStrip = strippedNestedPaths.getOrDefault(cand, Set.of());
                Path rootPath = mountSingleResolvedJarJar(cand.jarBytes(), pathsToStrip);
                mountedRoots.add(rootPath);

                if (cand.automaticModuleName() != null) {
                    blockedModules.add(cand.automaticModuleName());
                    CLAIMED_MODULES.add(cand.automaticModuleName());
                }
                blockedPackages.addAll(cand.packages());
                CLAIMED_PACKAGES.addAll(cand.packages());
            }

            if (skippedDuplicates > 0) {
                GuardLog.info("Dependencias anidadas (JarJar) resueltas en RAM: "
                        + mountedRoots.size() + " montada(s), "
                        + skippedDuplicates + " duplicada(s) omitida(s).");
            }
            return Collections.unmodifiableList(mountedRoots);
        } finally {
            for (PendingJarJar item : initialBatch) {
                GuardCrypto.wipe(item.jarBytes());
            }
            for (PendingJarJar cand : allCandidates) {
                GuardCrypto.wipe(cand.jarBytes());
            }
        }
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
        Set<String> packages = new HashSet<>();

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
                    String pkg = extractPackageFromClassEntry(sanitized);
                    if (pkg != null) {
                        packages.add(pkg);
                    }
                }
            }
        }

        if (depth == 0) {
            CLAIMED_PACKAGES.addAll(packages);
            byte[] manifestBytes = fs.getFileBytes(rootStr + "/META-INF/MANIFEST.MF");
            String autoMod = extractAutomaticModuleName(manifestBytes);
            if (autoMod != null) {
                CLAIMED_MODULES.add(autoMod);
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
        collectNestedForgeJarJars(fs, rootStr, depth);
    }

    private static Path mountSingleResolvedJarJar(byte[] jarBytes, Set<String> pathsToStrip) throws IOException {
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
                    throw new IOException("El archivo JarJar excede el número máximo permitido de entradas.");
                }

                String sanitized = sanitizeZipEntryName(entry.getName());
                if (sanitized == null || sanitized.isEmpty()) {
                    continue;
                }
                if (isForgeJarJarEntry(sanitized, pathsToStrip)) {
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
                        throw new IOException("El archivo JarJar excede el tamaño máximo permitido al descomprimir.");
                    }
                    fs.putFile(fullPath, content);
                }
            }
        }

        Path rootPath = fs.getPath(rootStr).toAbsolutePath().normalize();
        AUTHORIZED_ROOTS.add(rootPath);
        return rootPath;
    }

    private static boolean isForgeJarJarEntry(String sanitized, Set<String> pathsToStrip) {
        if ("META-INF/jarjar/metadata.json".equals(sanitized)) {
            return true;
        }
        if (pathsToStrip != null && pathsToStrip.contains(sanitized)) {
            return true;
        }
        return sanitized.startsWith("META-INF/jarjar/")
                && sanitized.toLowerCase(Locale.ROOT).endsWith(".jar");
    }

    private static void collectNestedForgeJarJars(
            XplixMemoryFileSystem fs,
            String rootStr,
            int depth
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
            fs.removeFile(jarJarMetaPath);
            return;
        }
        if (meta == null || !meta.has("jars") || !meta.get("jars").isJsonArray()) {
            fs.removeFile(jarJarMetaPath);
            return;
        }

        List<PendingJarJar> batch = new ArrayList<>();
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

            if (depth + 1 > MAX_NESTED_DEPTH) {
                GuardCrypto.wipe(copy);
                continue;
            }

            String coordinate = extractJarJarCoordinate(jarObj);
            String declaredVersion = extractJarJarVersion(jarObj);
            PendingJarJar candidate = inspectPendingJarJar(copy, coordinate, declaredVersion, depth + 1);
            if (candidate != null) {
                batch.add(candidate);
            } else {
                GuardCrypto.wipe(copy);
            }
        }
        fs.removeFile(jarJarMetaPath);

        if (!batch.isEmpty()) {
            synchronized (JARJAR_LOCK) {
                PENDING_FORGE_JARJARS.addAll(batch);
            }
        }
    }

    private static void expandNestedJarJarTree(
            PendingJarJar current,
            List<PendingJarJar> sink,
            Map<PendingJarJar, Set<String>> strippedNestedPaths
    ) {
        sink.add(current);
        if (current.depth() >= MAX_NESTED_DEPTH) {
            return;
        }

        // Paso 1: localizar únicamente META-INF/jarjar/metadata.json (sin leer JARs si no existe)
        byte[] nestedMetaBytes = null;
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(current.jarBytes()))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) continue;
                String sanitized = sanitizeZipEntryName(entry.getName());
                if ("META-INF/jarjar/metadata.json".equals(sanitized)) {
                    nestedMetaBytes = zis.readAllBytes();
                    break;
                }
            }
        } catch (IOException e) {
            return;
        }

        if (nestedMetaBytes == null) {
            return;
        }

        Map<String, JsonObject> declaredByPath = new LinkedHashMap<>();
        try {
            JsonObject meta = GSON.fromJson(new String(nestedMetaBytes, StandardCharsets.UTF_8), JsonObject.class);
            if (meta == null || !meta.has("jars") || !meta.get("jars").isJsonArray()) {
                return;
            }
            for (JsonElement elem : meta.getAsJsonArray("jars")) {
                if (!elem.isJsonObject()) continue;
                JsonObject jarObj = elem.getAsJsonObject();
                if (!jarObj.has("path") || !jarObj.get("path").isJsonPrimitive()) continue;
                String nestedRel = sanitizeZipEntryName(jarObj.get("path").getAsString());
                if (nestedRel != null && !nestedRel.isEmpty()) {
                    declaredByPath.put(nestedRel, jarObj);
                }
            }
        } catch (Exception ignored) {
            return;
        }

        if (declaredByPath.isEmpty()) {
            return;
        }

        strippedNestedPaths.put(current, Set.copyOf(declaredByPath.keySet()));

        // Paso 2: extraer cualquier ruta declarada en metadata.json (incluyendo META-INF/jars/*.jar, META-INF/jarjar/*.jar, etc.)
        Map<String, byte[]> nestedJars = new HashMap<>();
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(current.jarBytes()))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) continue;
                String sanitized = sanitizeZipEntryName(entry.getName());
                if (sanitized != null && declaredByPath.containsKey(sanitized)) {
                    nestedJars.put(sanitized, zis.readAllBytes());
                }
            }
        } catch (IOException e) {
            for (byte[] b : nestedJars.values()) GuardCrypto.wipe(b);
            return;
        }

        try {
            for (Map.Entry<String, JsonObject> entry : declaredByPath.entrySet()) {
                byte[] childBytes = nestedJars.remove(entry.getKey());
                if (childBytes == null) continue;

                JsonObject jarObj = entry.getValue();
                String coord = extractJarJarCoordinate(jarObj);
                String ver = extractJarJarVersion(jarObj);
                PendingJarJar child = inspectPendingJarJar(childBytes, coord, ver, current.depth() + 1);
                if (child != null) {
                    expandNestedJarJarTree(child, sink, strippedNestedPaths);
                } else {
                    GuardCrypto.wipe(childBytes);
                }
            }
        } finally {
            for (byte[] leftover : nestedJars.values()) {
                GuardCrypto.wipe(leftover);
            }
        }
    }

    private static PendingJarJar inspectPendingJarJar(
            byte[] jarBytes,
            String coordinate,
            String declaredVersion,
            int depth
    ) {
        Set<String> packages = new HashSet<>();
        byte[] manifestBytes = null;
        boolean hasModDescriptor = false;

        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(jarBytes))) {
            ZipEntry entry;
            int entries = 0;
            while ((entry = zis.getNextEntry()) != null) {
                entries++;
                if (entries > MAX_ENTRIES_PER_MOD) {
                    return null;
                }
                if (entry.isDirectory()) continue;
                String sanitized = sanitizeZipEntryName(entry.getName());
                if (sanitized == null || sanitized.isEmpty()) continue;

                if ("META-INF/MANIFEST.MF".equalsIgnoreCase(sanitized)) {
                    manifestBytes = zis.readAllBytes();
                } else if ("META-INF/mods.toml".equals(sanitized)
                        || "META-INF/neoforge.mods.toml".equals(sanitized)) {
                    hasModDescriptor = true;
                } else {
                    String pkg = extractPackageFromClassEntry(sanitized);
                    if (pkg != null) {
                        packages.add(pkg);
                    }
                }
            }
        } catch (IOException e) {
            GuardLog.warn("No se pudo inspeccionar un JAR anidado (JarJar) en memoria.");
            return null;
        }

        String autoMod = null;
        String manifestVersion = null;
        if (manifestBytes != null) {
            try (ByteArrayInputStream bais = new ByteArrayInputStream(manifestBytes)) {
                Manifest mf = new Manifest(bais);
                Attributes attrs = mf.getMainAttributes();
                String rawModName = attrs.getValue("Automatic-Module-Name");
                if (rawModName != null && !rawModName.isBlank()) {
                    // En JPMS los nombres de módulo distinguen mayúsculas/minúsculas (ej. "mixinextras" != "MixinExtras")
                    autoMod = rawModName.trim();
                }
                String fmlType = attrs.getValue("FMLModType");
                if (fmlType != null && !fmlType.isBlank()) {
                    hasModDescriptor = true;
                }
                String implVer = attrs.getValue("Implementation-Version");
                if (implVer != null && !implVer.isBlank()) {
                    manifestVersion = implVer.trim();
                }
            } catch (IOException ignored) {
            }
        }

        String version = (declaredVersion != null && !declaredVersion.isBlank())
                ? declaredVersion.trim()
                : (manifestVersion != null ? manifestVersion : "0");

        return new PendingJarJar(
                coordinate != null ? coordinate : "",
                version,
                autoMod,
                hasModDescriptor,
                Collections.unmodifiableSet(packages),
                depth,
                jarBytes.length,
                jarBytes
        );
    }

    private static String extractJarJarCoordinate(JsonObject jarObj) {
        if (!jarObj.has("identifier") || !jarObj.get("identifier").isJsonObject()) {
            return "";
        }
        JsonObject id = jarObj.getAsJsonObject("identifier");
        String group = id.has("group") && id.get("group").isJsonPrimitive()
                ? id.get("group").getAsString().trim()
                : "";
        String artifact = id.has("artifact") && id.get("artifact").isJsonPrimitive()
                ? id.get("artifact").getAsString().trim()
                : "";
        if (group.isEmpty() || artifact.isEmpty()) {
            return "";
        }
        return (group + ":" + artifact).toLowerCase(Locale.ROOT);
    }

    private static String extractJarJarVersion(JsonObject jarObj) {
        if (!jarObj.has("version")) {
            return null;
        }
        JsonElement verElem = jarObj.get("version");
        if (verElem.isJsonPrimitive()) {
            return verElem.getAsString().trim();
        }
        if (verElem.isJsonObject()) {
            JsonObject verObj = verElem.getAsJsonObject();
            if (verObj.has("artifactVersion") && verObj.get("artifactVersion").isJsonPrimitive()) {
                return verObj.get("artifactVersion").getAsString().trim();
            }
        }
        return null;
    }

    private static String extractPackageFromClassEntry(String sanitized) {
        if (!sanitized.endsWith(".class") || sanitized.startsWith("META-INF/")) {
            return null;
        }
        int lastSlash = sanitized.lastIndexOf('/');
        if (lastSlash <= 0) {
            return null;
        }
        return sanitized.substring(0, lastSlash).replace('/', '.');
    }

    private static String extractAutomaticModuleName(byte[] manifestBytes) {
        if (manifestBytes == null) {
            return null;
        }
        try (ByteArrayInputStream bais = new ByteArrayInputStream(manifestBytes)) {
            Manifest mf = new Manifest(bais);
            String raw = mf.getMainAttributes().getValue("Automatic-Module-Name");
            return (raw != null && !raw.isBlank()) ? raw.trim() : null;
        } catch (IOException e) {
            return null;
        }
    }

    private static int compareCandidates(PendingJarJar a, PendingJarJar b) {
        int verCmp = compareVersions(a.version(), b.version());
        if (verCmp != 0) return verCmp;

        int autoCmp = Boolean.compare(a.automaticModuleName() != null, b.automaticModuleName() != null);
        if (autoCmp != 0) return autoCmp;

        int descCmp = Boolean.compare(a.hasModDescriptor(), b.hasModDescriptor());
        if (descCmp != 0) return descCmp;

        int pkgCmp = Integer.compare(a.packages().size(), b.packages().size());
        if (pkgCmp != 0) return pkgCmp;

        return Integer.compare(a.byteSize(), b.byteSize());
    }

    static int compareVersions(String v1, String v2) {
        String s1 = (v1 == null || v1.isBlank()) ? "0" : v1.trim();
        String s2 = (v2 == null || v2.isBlank()) ? "0" : v2.trim();
        if (s1.equals(s2)) return 0;

        String[] p1 = splitVersionQualifier(s1);
        String[] p2 = splitVersionQualifier(s2);

        int mainCmp = compareVersionTokens(p1[0], p2[0]);
        if (mainCmp != 0) return mainCmp;

        boolean hasQual1 = !p1[1].isEmpty();
        boolean hasQual2 = !p2[1].isEmpty();
        if (!hasQual1 && !hasQual2) return 0;
        if (!hasQual1) return 1;  // release > pre-release
        if (!hasQual2) return -1;

        return compareQualifier(p1[1], p2[1]);
    }

    private static String[] splitVersionQualifier(String v) {
        int idx = 0;
        while ((idx = v.indexOf('-', idx)) >= 0) {
            if (idx + 1 < v.length() && Character.isLetter(v.charAt(idx + 1))) {
                return new String[]{v.substring(0, idx), v.substring(idx + 1)};
            }
            idx++;
        }
        return new String[]{v, ""};
    }

    private static int compareVersionTokens(String a, String b) {
        String[] t1 = a.split("[._+\\-]+");
        String[] t2 = b.split("[._+\\-]+");
        int max = Math.max(t1.length, t2.length);
        for (int i = 0; i < max; i++) {
            String s1 = i < t1.length ? t1[i] : "0";
            String s2 = i < t2.length ? t2[i] : "0";
            int cmp = compareSingleToken(s1, s2);
            if (cmp != 0) return cmp;
        }
        return 0;
    }

    private static int compareQualifier(String q1, String q2) {
        String[] t1 = q1.toLowerCase(Locale.ROOT).split("[._+\\-]+");
        String[] t2 = q2.toLowerCase(Locale.ROOT).split("[._+\\-]+");
        int rank1 = qualifierRank(t1.length > 0 ? t1[0] : "");
        int rank2 = qualifierRank(t2.length > 0 ? t2[0] : "");
        if (rank1 != rank2) {
            return Integer.compare(rank1, rank2);
        }
        int max = Math.max(t1.length, t2.length);
        for (int i = 0; i < max; i++) {
            String s1 = i < t1.length ? t1[i] : "0";
            String s2 = i < t2.length ? t2[i] : "0";
            int cmp = compareSingleToken(s1, s2);
            if (cmp != 0) return cmp;
        }
        return 0;
    }

    private static int qualifierRank(String tag) {
        return switch (tag) {
            case "snapshot", "dev" -> 1;
            case "alpha", "a" -> 2;
            case "beta", "b" -> 3;
            case "milestone", "m" -> 4;
            case "pre" -> 5;
            case "rc", "cr" -> 6;
            default -> 7;
        };
    }

    private static int compareSingleToken(String s1, String s2) {
        boolean n1 = isAllDigits(s1);
        boolean n2 = isAllDigits(s2);
        if (n1 && n2) {
            try {
                return Long.compare(Long.parseLong(s1), Long.parseLong(s2));
            } catch (NumberFormatException ignored) {
                return Integer.compare(s1.length(), s2.length()) != 0
                        ? Integer.compare(s1.length(), s2.length())
                        : s1.compareTo(s2);
            }
        }
        if (n1) return 1;
        if (n2) return -1;
        return s1.compareToIgnoreCase(s2);
    }

    private static boolean isAllDigits(String s) {
        if (s == null || s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) return false;
        }
        return true;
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
        CLAIMED_PACKAGES.clear();
        CLAIMED_MODULES.clear();
        synchronized (JARJAR_LOCK) {
            for (PendingJarJar p : PENDING_FORGE_JARJARS) {
                GuardCrypto.wipe(p.jarBytes());
            }
            PENDING_FORGE_JARJARS.clear();
        }
        XplixMemoryFileSystem.shared().wipeAll();
    }
}
