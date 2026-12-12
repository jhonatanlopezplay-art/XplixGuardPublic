package xplix.adrian.core.net;

import java.util.List;

/**
 * Manifest tipado devuelto por {@code POST /api/v2/manifest}.
 */
public record GuardManifest(
        boolean enabled,
        boolean strictOnline,
        boolean allowDebug,
        boolean allowJavaAgents,
        String instanceId,
        String instanceName,
        String sessionId,
        long issuedAtEpochSec,
        int heartbeatSeconds,
        BrandingInfo branding,
        List<ModEntry> mods,
        ResourcesInfo resources
) {
    public record BrandingInfo(
            String name,
            String subtitle,
            String accentColor,
            String bannerUrl,
            String discordUrl
    ) {
        public static BrandingInfo defaultBranding(String fallbackName) {
            String n = (fallbackName != null && !fallbackName.isBlank()) ? fallbackName : "XplixGuard";
            return new BrandingInfo(n, "Entorno protegido • Zero-Disk", "#6366F1", null, null);
        }
    }

    public record ModEntry(
            String id,
            String name,
            boolean required,
            boolean isProtected,
            String url,
            String sha512
    ) {}

    public record ResourcesInfo(
            String zipUrl,
            String sha256
    ) {}
}
