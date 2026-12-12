package xplix.adrian.core.logging;


public final class GuardLog {
    private static final String PREFIX = "[XplixGuard] ";
    private static final boolean DEBUG_ENABLED = Boolean.getBoolean("xplixguard.debug");

    private GuardLog() {}

    public static void info(String message) {
        System.out.println(PREFIX + message);
    }

    public static void warn(String message) {
        System.err.println(PREFIX + "[WARN] " + message);
    }

    public static void error(String message) {
        System.err.println(PREFIX + "[ERROR] " + message);
    }

    public static void debug(String message) {
        if (DEBUG_ENABLED) {
            System.out.println(PREFIX + "[DEBUG] " + message);
        }
    }
}
