package xplix.adrian.core.security;

import xplix.adrian.core.crypto.GuardCrypto;
import xplix.adrian.core.logging.GuardLog;

import java.io.IOException;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Enumeration;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.Manifest;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public final class RuntimeGuard {
    private static final Pattern THESEUS_JAR_NAME = Pattern.compile("^theseus(-[0-9a-f]{7,64})?\\.jar$");
    private static final String THESEUS_MAIN_CLASS = "com.modrinth.theseus.MinecraftLaunch";
    private static final String THESEUS_PREMAIN_CLASS = "com.modrinth.theseus.agent.TheseusAgent";
    private static final long MAX_THESEUS_JAR_BYTES = 10L * 1024L * 1024L;
    private static final int MAX_THESEUS_JAR_ENTRIES = 4000;

    private static final Set<String> SUSPICIOUS_THREAD_PREFIXES = Set.of(
            "JDWP Transport Listener",
            "JDWP Event Helper Thread",
            "JDWP Command Reader"
    );

    private RuntimeGuard() {}

    public static Optional<String> inspectEnvironment(boolean allowDebug, boolean allowJavaAgents) {
        if (!allowDebug) {
            Optional<String> argIssue = checkJvmArguments(false, allowJavaAgents);
            if (argIssue.isPresent()) return argIssue;

            Optional<String> threadIssue = checkDebuggerThreads();
            if (threadIssue.isPresent()) return threadIssue;

            Optional<String> tracerIssue = checkLinuxTracerPid();
            if (tracerIssue.isPresent()) return tracerIssue;
        } else if (!allowJavaAgents) {
            Optional<String> argIssue = checkJvmArguments(true, false);
            if (argIssue.isPresent()) return argIssue;
        }
        return Optional.empty();
    }

    public static Optional<String> inspectRuntimeTampering(boolean allowDebug) {
        if (allowDebug) {
            return Optional.empty();
        }
        Optional<String> threadIssue = checkDebuggerThreads();
        if (threadIssue.isPresent()) return threadIssue;
        return checkLinuxTracerPid();
    }

    private static Optional<String> checkJvmArguments(boolean allowDebug, boolean allowJavaAgents) {
        if (!allowDebug && Boolean.getBoolean("modrinth.debugAgent")) {
            return Optional.of("Modo de volcado de clases de depuración detectado en los argumentos de Java.");
        }

        List<String> args;
        try {
            args = ManagementFactory.getRuntimeMXBean().getInputArguments();
        } catch (Exception e) {
            return Optional.empty();
        }

        for (String raw : args) {
            if (raw == null) continue;
            String trimmed = raw.trim();
            String lower = trimmed.toLowerCase(Locale.ROOT);

            if (!allowDebug) {
                if (lower.startsWith("-agentlib:jdwp")
                        || lower.startsWith("-xrunjdwp")
                        || lower.equals("-xdebug")
                        || lower.startsWith("-agentlib:hprof")
                        || lower.startsWith("-agentpath:")
                        || lower.equals("-dmodrinth.debugagent=true")) {
                    return Optional.of("Entorno de depuración o inspección nativa detectado en los argumentos de Java.");
                }
            }

            if (!allowJavaAgents && lower.startsWith("-javaagent:")) {
                if (!isVerifiedModrinthLauncherAgent(trimmed, allowDebug)) {
                    GuardLog.debug("Agente JVM bloqueado por política de instancia.");
                    return Optional.of("Se detectó un agente JVM externo (-javaagent) no permitido en esta instancia.");
                }
            }
        }
        return Optional.empty();
    }

    static boolean isVerifiedModrinthLauncherAgent(String rawArg, boolean allowDebug) {
        if (!allowDebug && Boolean.getBoolean("modrinth.debugAgent")) {
            return false;
        }
        String mainCmd = System.getProperty("sun.java.command", "").trim();
        if (!mainCmd.startsWith(THESEUS_MAIN_CLASS)) {
            return false;
        }
        int colon = rawArg.indexOf(':');
        if (colon < 0 || colon + 1 >= rawArg.length()) {
            return false;
        }
        String spec = rawArg.substring(colon + 1).trim();
        if (spec.length() >= 2 && spec.startsWith("\"") && spec.endsWith("\"")) {
            spec = spec.substring(1, spec.length() - 1).trim();
        }
        if (!spec.toLowerCase(Locale.ROOT).endsWith(".jar")) {
            return false;
        }
        try {
            Path jarPath = Path.of(spec);
            return isVerifiedModrinthTheseusJar(jarPath);
        } catch (Exception e) {
            return false;
        }
    }

    static boolean isVerifiedModrinthTheseusJar(Path jarPath) {
        if (jarPath == null || !Files.isRegularFile(jarPath) || !Files.isReadable(jarPath)) {
            return false;
        }
        Path fileNamePath = jarPath.getFileName();
        if (fileNamePath == null) {
            return false;
        }
        String fileName = fileNamePath.toString().toLowerCase(Locale.ROOT);
        if (!THESEUS_JAR_NAME.matcher(fileName).matches()) {
            return false;
        }
        try {
            long size = Files.size(jarPath);
            if (size <= 0 || size > MAX_THESEUS_JAR_BYTES) {
                return false;
            }
            try (ZipFile zip = new ZipFile(jarPath.toFile())) {
                ZipEntry manifestEntry = zip.getEntry("META-INF/MANIFEST.MF");
                if (manifestEntry == null) {
                    return false;
                }
                Manifest manifest;
                try (InputStream in = zip.getInputStream(manifestEntry)) {
                    manifest = new Manifest(in);
                }
                Attributes mainAttrs = manifest.getMainAttributes();
                String premain = mainAttrs.getValue("Premain-Class");
                if (!THESEUS_PREMAIN_CLASS.equals(premain)) {
                    return false;
                }
                String agentClass = mainAttrs.getValue("Agent-Class");
                if (agentClass != null && !agentClass.isBlank()) {
                    return false;
                }
                if ("true".equalsIgnoreCase(mainAttrs.getValue("Can-Retransform-Classes"))
                        || "true".equalsIgnoreCase(mainAttrs.getValue("Can-Redefine-Classes"))) {
                    return false;
                }

                boolean hasMainLaunch = false;
                boolean hasAgentClass = false;
                int entries = 0;
                Enumeration<? extends ZipEntry> en = zip.entries();
                while (en.hasMoreElements()) {
                    entries++;
                    if (entries > MAX_THESEUS_JAR_ENTRIES) {
                        return false;
                    }
                    ZipEntry ze = en.nextElement();
                    String name = ze.getName();
                    if (!name.endsWith(".class")) {
                        continue;
                    }
                    if ("module-info.class".equals(name) || name.endsWith("/module-info.class")) {
                        continue;
                    }
                    if (!name.startsWith("com/modrinth/theseus/")) {
                        return false;
                    }
                    if ("com/modrinth/theseus/MinecraftLaunch.class".equals(name)) {
                        hasMainLaunch = true;
                    } else if ("com/modrinth/theseus/agent/TheseusAgent.class".equals(name)) {
                        hasAgentClass = true;
                    }
                }
                return hasMainLaunch && hasAgentClass;
            }
        } catch (Exception e) {
            return false;
        }
    }

    private static Optional<String> checkDebuggerThreads() {
        try {
            for (Thread t : Thread.getAllStackTraces().keySet()) {
                String name = t.getName();
                if (name == null) continue;
                for (String prefix : SUSPICIOUS_THREAD_PREFIXES) {
                    if (name.startsWith(prefix)) {
                        return Optional.of("Se detectó un depurador JDWP conectado a la JVM.");
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return Optional.empty();
    }

    private static Optional<String> checkLinuxTracerPid() {
        Path statusFile = Path.of("/proc/self/status");
        if (!Files.isReadable(statusFile)) {
            return Optional.empty();
        }
        try {
            for (String line : Files.readAllLines(statusFile, StandardCharsets.UTF_8)) {
                if (line.startsWith("TracerPid:")) {
                    String val = line.substring("TracerPid:".length()).trim();
                    if (!"0".equals(val) && !val.isEmpty()) {
                        return Optional.of("Se detectó un proceso externo inspeccionando la memoria del juego (ptrace).");
                    }
                    break;
                }
            }
        } catch (IOException ignored) {
        }
        return Optional.empty();
    }

    public static String computeSelfSha256() {
        try {
            CodeSource cs = RuntimeGuard.class.getProtectionDomain().getCodeSource();
            if (cs == null || cs.getLocation() == null) {
                return "unknown";
            }
            URL loc = cs.getLocation();
            URI uri = loc.toURI();
            Path selfPath = resolveCodeSourcePath(uri);
            if (selfPath == null) {
                return "virtual";
            }
            if (!Files.isRegularFile(selfPath)) {
                return "dev-classes";
            }
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[16 * 1024];
            try (InputStream in = Files.newInputStream(selfPath)) {
                int n;
                while ((n = in.read(buf)) != -1) {
                    md.update(buf, 0, n);
                }
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (Exception e) {
            return "unknown";
        }
    }

    private static Path resolveCodeSourcePath(URI uri) {
        String scheme = uri.getScheme();
        if ("file".equalsIgnoreCase(scheme)) {
            return Path.of(uri);
        }
        if ("union".equalsIgnoreCase(scheme)) {
            String ssp = uri.getSchemeSpecificPart();
            if (ssp == null || ssp.isBlank()) return null;
            int bang = ssp.indexOf("!/");
            if (bang >= 0) ssp = ssp.substring(0, bang);
            int hash = ssp.lastIndexOf('#');
            if (hash >= 0) ssp = ssp.substring(0, hash);
            if (ssp.startsWith("file:")) {
                return Path.of(URI.create(ssp));
            }
            if (ssp.length() >= 3 && ssp.charAt(0) == '/' && ssp.charAt(2) == ':') {
                ssp = ssp.substring(1);
            }
            return Path.of(ssp);
        }
        return null;
    }

    public static String computeDeviceFingerprint(String packCode) {
        StringBuilder raw = new StringBuilder(256);
        raw.append("xpg-fp-v1:").append(packCode == null ? "" : packCode);
        raw.append("|os=").append(System.getProperty("os.name", ""));
        raw.append("|arch=").append(System.getProperty("os.arch", ""));
        raw.append("|cpus=").append(Runtime.getRuntime().availableProcessors());

        String machineId = readFirstNonBlank(Path.of("/etc/machine-id"), Path.of("/var/lib/dbus/machine-id"));
        if (machineId != null) {
            raw.append("|mid=").append(machineId);
        } else {
            raw.append("|cn=").append(System.getenv().getOrDefault("COMPUTERNAME", ""));
            raw.append("|pi=").append(System.getenv().getOrDefault("PROCESSOR_IDENTIFIER", ""));
            raw.append("|hn=").append(System.getenv().getOrDefault("HOSTNAME", ""));
        }

        byte[] bytes = raw.toString().getBytes(StandardCharsets.UTF_8);
        try {
            return GuardCrypto.sha256Hex(bytes);
        } finally {
            GuardCrypto.wipe(bytes);
        }
    }

    private static String readFirstNonBlank(Path... paths) {
        for (Path p : paths) {
            try {
                if (Files.isReadable(p)) {
                    String content = Files.readString(p, StandardCharsets.UTF_8).trim();
                    if (!content.isEmpty()) return content;
                }
            } catch (IOException ignored) {
            }
        }
        return null;
    }

    public static long solveProofOfWork(String nonce, int difficultyBits) {
        int diff = Math.max(0, Math.min(24, difficultyBits));
        if (diff == 0) return 0L;

        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] prefix = (nonce + ":").getBytes(StandardCharsets.UTF_8);
            for (long counter = 0; counter < 50_000_000L; counter++) {
                md.reset();
                md.update(prefix);
                md.update(Long.toString(counter).getBytes(StandardCharsets.US_ASCII));
                byte[] digest = md.digest();
                if (hasLeadingZeroBits(digest, diff)) {
                    return counter;
                }
            }
            throw new IllegalStateException("No se pudo resolver Proof-of-Work dentro del límite.");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 no disponible", e);
        }
    }

    static boolean hasLeadingZeroBits(byte[] digest, int bits) {
        int remaining = bits;
        for (int i = 0; i < digest.length && remaining > 0; i++) {
            int b = digest[i] & 0xff;
            if (remaining >= 8) {
                if (b != 0) return false;
                remaining -= 8;
            } else {
                int mask = (0xff << (8 - remaining)) & 0xff;
                if ((b & mask) != 0) return false;
                remaining = 0;
            }
        }
        return true;
    }

    public static String resolveCommandLinePlayerName() {
        return parseCommandLineArg("--username");
    }

    public static String resolveCommandLinePlayerUuid() {
        return parseCommandLineArg("--uuid");
    }

    private static String parseCommandLineArg(String flag) {
        try {
            String cmd = System.getProperty("sun.java.command", "");
            if (cmd == null || cmd.isBlank()) return null;
            String[] tokens = cmd.trim().split("\\s+");
            for (int i = 0; i < tokens.length - 1; i++) {
                if (flag.equals(tokens[i])) {
                    String val = tokens[i + 1].trim();
                    if (!val.isEmpty() && !val.startsWith("--")) {
                        return val;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }
}
