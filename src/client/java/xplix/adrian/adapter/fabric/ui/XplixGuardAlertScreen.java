package xplix.adrian.adapter.fabric.ui;

import net.minecraft.client.MinecraftClient;
import net.minecraft.client.gui.DrawContext;
import net.minecraft.client.gui.screen.Screen;
import net.minecraft.client.gui.widget.ButtonWidget;
import net.minecraft.text.OrderedText;
import net.minecraft.text.Text;
import net.minecraft.util.Util;
import xplix.adrian.core.net.GuardManifest;

import java.net.URI;
import java.util.List;

/**
 * Pantalla nativa de Minecraft (CAPA C) mostrada cuando el heartbeat o el watchdog
 * cierran la sesión mientras el jugador está in-game, evitando un cierre brusco sin aviso.
 */
public final class XplixGuardAlertScreen extends Screen {
    private static final int AUTO_EXIT_SECONDS = 15;

    private final String headerTitle;
    private final String reason;
    private final String brandName;
    private final String discordUrl;
    private final int accentArgb;
    private final long openedAtMillis;
    private boolean stopRequested = false;

    public XplixGuardAlertScreen(
            String headerTitle,
            String reason,
            GuardManifest.BrandingInfo branding,
            boolean isCritical
    ) {
        super(Text.literal(headerTitle));
        this.headerTitle = headerTitle;
        this.reason = (reason != null && !reason.isBlank()) ? reason : "Se cerró tu acceso a esta instancia.";
        this.brandName = (branding != null && branding.name() != null && !branding.name().isBlank())
                ? branding.name()
                : "XplixGuard";
        this.discordUrl = (branding != null && branding.discordUrl() != null && !branding.discordUrl().isBlank())
                ? branding.discordUrl().trim()
                : null;
        this.accentArgb = isCritical ? 0xFFEF4444 : 0xFFF59E0B;
        this.openedAtMillis = System.currentTimeMillis();
    }

    @Override
    public boolean shouldCloseOnEsc() {
        return false;
    }

    @Override
    protected void init() {
        int cardW = 340;
        int cardH = 190;
        int cardX = (this.width - cardW) / 2;
        int cardY = (this.height - cardH) / 2;
        int btnY = cardY + cardH - 34;

        boolean hasDiscord = discordUrl != null
                && (discordUrl.startsWith("https://") || discordUrl.startsWith("http://"));

        if (hasDiscord) {
            int btnW = 144;
            this.addDrawableChild(ButtonWidget.builder(Text.literal("Soporte / Discord"), b -> openDiscord())
                    .dimensions(cardX + 18, btnY, btnW, 20)
                    .build());
            this.addDrawableChild(ButtonWidget.builder(Text.literal("Salir de Minecraft"), b -> exitGame())
                    .dimensions(cardX + cardW - 18 - btnW, btnY, btnW, 20)
                    .build());
        } else {
            int btnW = 180;
            this.addDrawableChild(ButtonWidget.builder(Text.literal("Salir de Minecraft"), b -> exitGame())
                    .dimensions(cardX + (cardW - btnW) / 2, btnY, btnW, 20)
                    .build());
        }
    }

    @Override
    public void tick() {
        if (remainingSeconds() <= 0) {
            exitGame();
        }
    }

    @Override
    public void render(DrawContext context, int mouseX, int mouseY, float delta) {
        // Fondo oscuro traslúcido
        context.fill(0, 0, this.width, this.height, 0xE6080C16);

        int cardW = 340;
        int cardH = 190;
        int cardX = (this.width - cardW) / 2;
        int cardY = (this.height - cardH) / 2;

        // Tarjeta oscura principal + borde sutil + barra superior de estado
        context.fill(cardX, cardY, cardX + cardW, cardY + cardH, 0xF5111827);
        context.fill(cardX, cardY, cardX + cardW, cardY + 3, accentArgb);
        drawBorder(context, cardX, cardY, cardW, cardH, 0x33FFFFFF);

        // Etiqueta superior de marca
        context.drawTextWithShadow(
                this.textRenderer,
                Text.literal(brandName + "  •  XplixGuard"),
                cardX + 18,
                cardY + 14,
                0xFF94A3B8
        );

        // Título de alerta
        context.drawTextWithShadow(
                this.textRenderer,
                Text.literal(headerTitle),
                cardX + 18,
                cardY + 32,
                0xFFF8FAFC
        );

        // Línea separadora
        context.fill(cardX + 18, cardY + 48, cardX + cardW - 18, cardY + 49, 0x22FFFFFF);

        // Motivo con ajuste automático de línea
        List<OrderedText> lines = this.textRenderer.wrapLines(Text.literal(reason), cardW - 36);
        int textY = cardY + 60;
        int maxLines = Math.min(lines.size(), 6);
        for (int i = 0; i < maxLines; i++) {
            context.drawTextWithShadow(this.textRenderer, lines.get(i), cardX + 18, textY, 0xFFCBD5E1);
            textY += 12;
        }

        // Cuenta regresiva
        int rem = remainingSeconds();
        String countdown = "Cerrando automáticamente en " + rem + "s...";
        int cw = this.textRenderer.getWidth(countdown);
        context.drawTextWithShadow(
                this.textRenderer,
                Text.literal(countdown),
                cardX + (cardW - cw) / 2,
                cardY + cardH - 50,
                0xFF64748B
        );

        super.render(context, mouseX, mouseY, delta);
    }

    private int remainingSeconds() {
        long elapsed = (System.currentTimeMillis() - openedAtMillis) / 1000L;
        return (int) Math.max(0L, AUTO_EXIT_SECONDS - elapsed);
    }

    private void openDiscord() {
        if (discordUrl == null) return;
        try {
            Util.getOperatingSystem().open(URI.create(discordUrl));
        } catch (Exception ignored) {
        }
    }

    private void exitGame() {
        if (stopRequested) return;
        stopRequested = true;
        MinecraftClient mc = this.client != null ? this.client : MinecraftClient.getInstance();
        if (mc != null) {
            mc.scheduleStop();
        } else {
            System.exit(0);
        }
    }

    private static void drawBorder(DrawContext ctx, int x, int y, int w, int h, int color) {
        ctx.fill(x, y, x + w, y + 1, color);
        ctx.fill(x, y + h - 1, x + w, y + h, color);
        ctx.fill(x, y, x + 1, y + h, color);
        ctx.fill(x + w - 1, y, x + w, y + h, color);
    }
}
