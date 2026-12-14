package xplix.adrian.adapter.neoforge.runtime;

import net.minecraft.Util;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.util.FormattedCharSequence;
import xplix.adrian.core.net.GuardManifest;

import java.net.URI;
import java.util.List;

public final class XplixGuardNeoForgeAlertScreen extends Screen {
    private static final int AUTO_EXIT_SECONDS = 15;

    private final String headerTitle;
    private final String reason;
    private final String brandName;
    private final String discordUrl;
    private final int indicatorArgb;
    private final long openedAtMillis;
    private boolean stopRequested = false;

    public XplixGuardNeoForgeAlertScreen(
            String headerTitle,
            String reason,
            GuardManifest.BrandingInfo branding,
            boolean isCritical
    ) {
        super(Component.literal(headerTitle));
        this.headerTitle = headerTitle;
        this.reason = (reason != null && !reason.isBlank()) ? reason : "Se cerró tu acceso a esta instancia.";
        this.brandName = (branding != null && branding.name() != null && !branding.name().isBlank())
                ? branding.name()
                : "XplixGuard";
        this.discordUrl = (branding != null && branding.discordUrl() != null && !branding.discordUrl().isBlank())
                ? branding.discordUrl().trim()
                : null;
        this.indicatorArgb = isCritical ? 0xFFDC2626 : 0xFFD97706;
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
            this.addRenderableWidget(Button.builder(Component.literal("Soporte / Discord"), b -> openDiscord())
                    .bounds(cardX + 18, btnY, btnW, 20)
                    .build());
            this.addRenderableWidget(Button.builder(Component.literal("Salir de Minecraft"), b -> exitGame())
                    .bounds(cardX + cardW - 18 - btnW, btnY, btnW, 20)
                    .build());
        } else {
            int btnW = 180;
            this.addRenderableWidget(Button.builder(Component.literal("Salir de Minecraft"), b -> exitGame())
                    .bounds(cardX + (cardW - btnW) / 2, btnY, btnW, 20)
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
    public void renderBackground(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        graphics.fill(0, 0, this.width, this.height, 0xE6121418);
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        super.render(graphics, mouseX, mouseY, partialTick);

        int cardW = 340;
        int cardH = 190;
        int cardX = (this.width - cardW) / 2;
        int cardY = (this.height - cardH) / 2;

        graphics.fill(cardX, cardY, cardX + cardW, cardY + cardH, 0xFF181B21);
        graphics.fill(cardX, cardY, cardX + cardW, cardY + 2, indicatorArgb);
        drawBorder(graphics, cardX, cardY, cardW, cardH, 0xFF262A33);

        graphics.drawString(this.font, brandName + "  •  XplixGuard", cardX + 18, cardY + 14, 0xFF9CA3AF);
        graphics.drawString(this.font, headerTitle, cardX + 18, cardY + 32, 0xFFF3F4F6);
        graphics.fill(cardX + 18, cardY + 48, cardX + cardW - 18, cardY + 49, 0xFF262A33);

        List<FormattedCharSequence> lines = this.font.split(Component.literal(reason), cardW - 36);
        int textY = cardY + 60;
        int maxLines = Math.min(lines.size(), 6);
        for (int i = 0; i < maxLines; i++) {
            graphics.drawString(this.font, lines.get(i), cardX + 18, textY, 0xFFCBD5E1);
            textY += 12;
        }

        int rem = remainingSeconds();
        String countdown = "Cerrando automáticamente en " + rem + "s...";
        int cw = this.font.width(countdown);
        graphics.drawString(this.font, countdown, cardX + (cardW - cw) / 2, cardY + cardH - 50, 0xFF6B7280);

        for (var renderable : this.renderables) {
            renderable.render(graphics, mouseX, mouseY, partialTick);
        }
    }

    private int remainingSeconds() {
        long elapsed = (System.currentTimeMillis() - openedAtMillis) / 1000L;
        return (int) Math.max(0L, AUTO_EXIT_SECONDS - elapsed);
    }

    private void openDiscord() {
        if (discordUrl == null) return;
        try {
            Util.getPlatform().openUri(URI.create(discordUrl));
        } catch (Exception ignored) {
        }
    }

    private void exitGame() {
        if (stopRequested) return;
        stopRequested = true;
        Minecraft mc = this.minecraft != null ? this.minecraft : Minecraft.getInstance();
        if (mc != null) {
            mc.stop();
        } else {
            System.exit(0);
        }
    }

    private static void drawBorder(GuiGraphics g, int x, int y, int w, int h, int color) {
        g.fill(x, y, x + w, y + 1, color);
        g.fill(x, y + h - 1, x + w, y + h, color);
        g.fill(x, y, x + 1, y + h, color);
        g.fill(x + w - 1, y, x + w, y + h, color);
    }
}
