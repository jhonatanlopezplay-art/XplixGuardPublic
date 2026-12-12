package xplix.adrian.core.security;

import xplix.adrian.core.crypto.GuardCrypto;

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
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Endurecimiento de entorno JVM y atestación de cliente (CAPA B):
 * <ul>
 *   <li>Detección de flags de debug/dumping ({@code -agentlib:jdwp}, {@code -Xrunjdwp}, {@code -Xdebug}, {@code -agentpath:}, {@code -javaagent:}).</li>
 *   <li>Detección de hilos JDWP activos y adjunción de depuradores/ptrace en Linux ({@code /proc/self/status -> TracerPid}).</li>
 *   <li>Cálculo SHA-256 del propio JAR de XplixGuard (auto-integridad).</li>
 *   <li>Fingerprint de dispositivo 100% irreversible (SHA-256 con sal por instancia, sin PII).</li>
 *   <li>Resolvedor rápido de Proof-of-Work SHA-256 para el desafío v2.</li>
 * </ul>
 */
public final class RuntimeGuard {
    private static final Set<String> SUSPICIOUS_THREAD_PREFIXES = Set.of(
            "JDWP Transport Listener",
            "JDWP Event Helper Thread",
            "JDWP Command Reader"
    );

    private RuntimeGuard() {}

    /**
     * Inspecciona el entorno JVM en busca de depuradores, agentes de volcado o ptrace.
     *
     * @param allowDebug      true solo si el panel de la instancia autorizó depuración explícitamente
     * @param allowJavaAgents true solo si el panel autorizó {@code -javaagent} (p. ej. authlib-injector)
     * @return mensaje descriptivo si se detecta una violación; {@link Optional#empty()} si el entorno está limpio
     */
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

    /**
     * Comprobación liviana pensada para ejecutarse periódicamente en runtime (watchdog).
     */
    public static Optional<String> inspectRuntimeTampering(boolean allowDebug) {
        if (allowDebug) {
            return Optional.empty();
        }
        Optional<String> threadIssue = checkDebuggerThreads();
        if (threadIssue.isPresent()) return threadIssue;
        return checkLinuxTracerPid();
    }

    private static Optional<String> checkJvmArguments(boolean allowDebug, boolean allowJavaAgents) {
        List<String> args;
        try {
            args = ManagementFactory.getRuntimeMXBean().getInputArguments();
        } catch (Exception e) {
            return Optional.empty();
        }

        for (String raw : args) {
            if (raw == null) continue;
            String lower = raw.toLowerCase(Locale.ROOT).trim();

            if (!allowDebug) {
                if (lower.startsWith("-agentlib:jdwp")
                        || lower.startsWith("-xrunjdwp")
                        || lower.equals("-xdebug")
                        || lower.startsWith("-agentlib:hprof")
                        || lower.startsWith("-agentpath:")) {
                    return Optional.of("Entorno de depuración o inspección nativa detectado en los argumentos de Java.");
                }
            }

            if (!allowJavaAgents && lower.startsWith("-javaagent:")) {
                return Optional.of("Se detectó un agente JVM externo (-javaagent) no permitido en esta instancia.");
            }
        }
        return Optional.empty();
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

    /**
     * Calcula el SHA-256 del propio archivo JAR de XplixGuard para auto-integridad.
     */
    public static String computeSelfSha256() {
        try {
            CodeSource cs = RuntimeGuard.class.getProtectionDomain().getCodeSource();
            if (cs == null || cs.getLocation() == null) {
                return "unknown";
            }
            URL loc = cs.getLocation();
            URI uri = loc.toURI();
            if (!"file".equalsIgnoreCase(uri.getScheme())) {
                return "virtual";
            }
            Path selfPath = Path.of(uri);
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

    /**
     * Genera un fingerprint estable e irreversible (SHA-256 con sal de instancia)
     * sin transmitir jamás nombres de usuario, rutas locales ni identificadores en claro.
     */
    public static String computeDeviceFingerprint(String packCode) {
        StringBuilder raw = new StringBuilder(256);
        raw.append("xpg-fp-v1:").append(packCode == null ? "" : packCode);
        raw.append("|os=").append(System.getProperty("os.name", ""));
        raw.append("|arch=").append(System.getProperty("os.arch", ""));
        raw.append("|cpus=").append(Runtime.getRuntime().availableProcessors());

        // Señales estables del host (hasheadas en un solo sentido)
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

    /**
     * Resuelve el Proof-of-Work liviano del protocolo v2:
     * busca un entero {@code powNonce} tal que {@code SHA-256(nonce + ":" + powNonce)}
     * comience con al menos {@code difficultyBits} bits en cero.
     */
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
}
