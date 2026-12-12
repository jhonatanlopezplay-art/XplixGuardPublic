package xplix.adrian.adapter.fabric.mixin;

import net.minecraft.client.MinecraftClient;
import net.minecraft.client.font.TextRenderer;
import net.minecraft.client.gui.DrawContext;
import net.minecraft.client.gui.screen.TitleScreen;
import net.minecraft.client.toast.SystemToast;
import net.minecraft.text.Text;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;
import xplix.adrian.core.GuardBootstrap;
import xplix.adrian.core.net.GuardManifest;
import xplix.adrian.core.ui.GuardSplashScreen;

import java.awt.Color;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Dibuja un badge discreto de estado protegido en el menú principal y muestra
 * un Toast nativo de bienvenida la primera vez que se verifica la sesión (CAPA C).
 */
@Mixin(TitleScreen.class)
public abstract class TitleScreenMixin {
    @Unique
    private static final AtomicBoolean WELCOME_TOAST_SHOWN = new AtomicBoolean(false);

    @Inject(method = "render", at = @At("TAIL"))
    private void xplixguard$renderStatusBadge(DrawContext context, int mouseX, int mouseY, float delta, CallbackInfo ci) {
        GuardBootstrap.BootstrapResult res = GuardBootstrap.getLastResult();
        if (res == null || res.status() != GuardBootstrap.Status.READY || res.manifest() == null) {
            return;
        }

        MinecraftClient client = MinecraftClient.getInstance();
        if (client == null || client.textRenderer == null) return;

        GuardManifest manifest = res.manifest();
        GuardManifest.BrandingInfo branding = manifest.branding();
        String brandName = (branding != null && branding.name() != null && !branding.name().isBlank())
                ? branding.name()
                : "XplixGuard";

        if (WELCOME_TOAST_SHOWN.compareAndSet(false, true)) {
            int modCount = manifest.mods() != null ? manifest.mods().size() : 0;
            String desc = brandName + " (" + modCount + " mod" + (modCount == 1 ? "" : "s") + " en RAM)";
            SystemToast.show(
                    client.getToastManager(),
                    SystemToast.Type.PERIODIC_NOTIFICATION,
                    Text.literal("XplixGuard • Protegido"),
                    Text.literal(desc)
            );
        }

        int accentArgb = 0xFF6366F1;
        if (branding != null && branding.accentColor() != null) {
            Color parsed = GuardSplashScreen.parseHexColor(branding.accentColor());
            if (parsed != null) {
                accentArgb = 0xFF000000 | (parsed.getRGB() & 0x00FFFFFF);
            }
        }

        String badgeText = "XplixGuard  •  " + brandName;
        TextRenderer tr = client.textRenderer;
        int textW = tr.getWidth(badgeText);
        int pillW = textW + 24;
        int pillH = 18;
        int x = context.getScaledWindowWidth() - pillW - 8;
        int y = 8;

        // Fondo glass oscuro + borde sutil + acento izquierdo + punto verde de estado
        context.fill(x, y, x + pillW, y + pillH, 0xCC0B101E);
        context.fill(x, y, x + 2, y + pillH, accentArgb);
        context.fill(x, y, x + pillW, y + 1, 0x26FFFFFF);
        context.fill(x, y + pillH - 1, x + pillW, y + pillH, 0x26FFFFFF);
        context.fill(x + pillW - 1, y, x + pillW, y + pillH, 0x26FFFFFF);

        // Punto verde activo
        context.fill(x + 8, y + 6, x + 13, y + 11, 0xFF10B981);

        context.drawTextWithShadow(tr, Text.literal(badgeText), x + 18, y + 5, 0xFFE2E8F0);
    }
}
