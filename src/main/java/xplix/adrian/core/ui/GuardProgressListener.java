package xplix.adrian.core.ui;

import xplix.adrian.core.net.GuardManifest;

public interface GuardProgressListener {
    GuardProgressListener NOOP = new GuardProgressListener() {};

    default void onBranding(GuardManifest.BrandingInfo branding) {}

    default void onPhase(String status, int percent) {}

    default void onDetail(String detail) {}
}
