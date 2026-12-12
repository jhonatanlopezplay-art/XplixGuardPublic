package xplix.adrian.core.ui;

import xplix.adrian.core.net.GuardManifest;

/**
 * Callback loader-agnóstico para reportar progreso y branding del arranque hacia el Splash Screen.
 */
public interface GuardProgressListener {
    GuardProgressListener NOOP = new GuardProgressListener() {};

    default void onBranding(GuardManifest.BrandingInfo branding) {}

    /**
     * @param status  texto principal de la fase actual
     * @param percent porcentaje 0..100, o valor negativo para animación indeterminada
     */
    default void onPhase(String status, int percent) {}

    default void onDetail(String detail) {}
}
