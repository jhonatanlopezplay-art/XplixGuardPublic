package xplix.adrian.core.ui;

import xplix.adrian.core.logging.GuardLog;
import xplix.adrian.core.net.GuardApiClient;
import xplix.adrian.core.net.GuardManifest;

import javax.imageio.ImageIO;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.border.EmptyBorder;
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GraphicsEnvironment;
import java.awt.Point;
import java.awt.RenderingHints;
import java.awt.Shape;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.MouseMotionAdapter;
import java.awt.geom.Path2D;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Splash Preloader minimalista y plano (loader-agnóstico — CAPA C).
 * Diseño sobrio sin degradados, pocos colores y un ícono central grande flotante.
 */
public final class GuardSplashScreen implements GuardProgressListener {
    private static final int WIDTH = 400;
    private static final int HEIGHT = 270;
    private static final int CORNER_ARC = 18;
    private static final int ICON_SIZE = 84;
    private static final int ICON_ARC = 18;

    // Paleta plana minimalista (pocos colores, cero degradados)
    private static final Color BG_SURFACE = new Color(0x12, 0x14, 0x18);
    private static final Color CARD_SURFACE = new Color(0x18, 0x1B, 0x21);
    private static final Color BORDER_SUBTLE = new Color(0x26, 0x2A, 0x33);
    private static final Color TRACK_BG = new Color(0x23, 0x27, 0x30);
    private static final Color BTN_SECONDARY = new Color(0x27, 0x2C, 0x36);
    private static final Color DEFAULT_ACCENT = new Color(0xE5, 0xE7, 0xEB);
    private static final Color TEXT_PRIMARY = new Color(0xF3, 0xF4, 0xF6);
    private static final Color TEXT_SECONDARY = new Color(0x9C, 0xA3, 0xAF);
    private static final Color TEXT_MUTED = new Color(0x6B, 0x72, 0x80);

    private static volatile GuardSplashScreen active;

    private final JFrame frame;
    private final SplashCanvas canvas;
    private final JPanel modalOverlay;
    private final Timer animTimer;

    private volatile String brandName = "XplixGuard";
    private volatile String statusText = "Inicializando entorno seguro...";
    private volatile String detailText = "Verificando integridad";
    private volatile Color accentColor = DEFAULT_ACCENT;
    private volatile BufferedImage centerIcon;
    private volatile int targetProgress = -1; // < 0 => indeterminado
    private float displayedProgress = 0f;
    private float animTick = 0f;
    private Point dragOffset = null;

    public record ModalAction(String id, String label, boolean primary) {}

    public static boolean isUiSupported() {
        if (GraphicsEnvironment.isHeadless()) return false;
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return !os.contains("mac");
    }

    public static synchronized GuardSplashScreen open() {
        if (!isUiSupported()) {
            return null;
        }
        if (active != null) {
            return active;
        }
        AtomicReference<GuardSplashScreen> ref = new AtomicReference<>();
        runOnEdtAndWait(() -> {
            try {
                GuardSplashScreen screen = new GuardSplashScreen();
                screen.frame.setVisible(true);
                ref.set(screen);
            } catch (Exception e) {
                GuardLog.debug("No se pudo abrir la ventana splash: " + e.getMessage());
            }
        });
        active = ref.get();
        return active;
    }

    public static synchronized void closeActive() {
        GuardSplashScreen current = active;
        active = null;
        if (current != null) {
            current.dispose();
        }
    }

    public static String showStandaloneModal(
            String title,
            String message,
            boolean isError,
            GuardManifest.BrandingInfo branding,
            List<ModalAction> actions
    ) {
        if (!isUiSupported()) {
            return "close";
        }
        GuardSplashScreen screen = open();
        if (screen == null) {
            return "close";
        }
        if (branding != null) {
            screen.onBranding(branding);
        }
        return screen.showModalBlocking(title, message, isError, actions);
    }

    private GuardSplashScreen() {
        this.centerIcon = null;

        this.frame = new JFrame("XplixGuard");
        this.frame.setUndecorated(true);
        this.frame.setSize(WIDTH, HEIGHT);
        this.frame.setResizable(false);
        this.frame.setAlwaysOnTop(true);
        this.frame.setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);
        this.frame.setLocationRelativeTo(null);
        try {
            this.frame.setShape(new RoundRectangle2D.Double(0, 0, WIDTH, HEIGHT, CORNER_ARC, CORNER_ARC));
        } catch (UnsupportedOperationException ignored) {
        }

        this.canvas = new SplashCanvas();
        this.canvas.setLayout(new BorderLayout());
        this.canvas.setPreferredSize(new Dimension(WIDTH, HEIGHT));

        this.modalOverlay = new JPanel(new BorderLayout()) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setColor(new Color(12, 14, 18, 225));
                g2.fillRect(0, 0, getWidth(), getHeight());
                g2.dispose();
            }
        };
        this.modalOverlay.setOpaque(false);
        this.modalOverlay.setVisible(false);
        this.modalOverlay.setBorder(new EmptyBorder(20, 20, 20, 20));
        this.canvas.add(this.modalOverlay, BorderLayout.CENTER);

        // Permitir arrastrar la ventana sin bordes
        this.canvas.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                dragOffset = e.getPoint();
            }
            @Override
            public void mouseReleased(MouseEvent e) {
                dragOffset = null;
            }
        });
        this.canvas.addMouseMotionListener(new MouseMotionAdapter() {
            @Override
            public void mouseDragged(MouseEvent e) {
                if (dragOffset != null) {
                    Point loc = frame.getLocation();
                    frame.setLocation(loc.x + e.getX() - dragOffset.x, loc.y + e.getY() - dragOffset.y);
                }
            }
        });

        this.frame.setContentPane(this.canvas);

        this.animTimer = new Timer(16, e -> {
            animTick += 0.045f;
            if (targetProgress >= 0) {
                float target = Math.min(100f, targetProgress);
                displayedProgress += (target - displayedProgress) * 0.18f;
                if (Math.abs(target - displayedProgress) < 0.2f) {
                    displayedProgress = target;
                }
            }
            canvas.repaint();
        });
        this.animTimer.start();
    }

    @Override
    public void onBranding(GuardManifest.BrandingInfo branding) {
        if (branding == null) return;
        if (branding.name() != null && !branding.name().isBlank()) {
            this.brandName = branding.name();
        }
        Color parsed = parseHexColor(branding.accentColor());
        if (parsed != null) {
            this.accentColor = parsed;
        }
        if (branding.bannerUrl() != null && !branding.bannerUrl().isBlank()) {
            loadRemoteIconAsync(branding.bannerUrl());
        }
        SwingUtilities.invokeLater(canvas::repaint);
    }

    @Override
    public void onPhase(String status, int percent) {
        if (status != null) {
            this.statusText = status;
        }
        this.targetProgress = percent;
        SwingUtilities.invokeLater(canvas::repaint);
    }

    @Override
    public void onDetail(String detail) {
        this.detailText = detail != null ? detail : "";
        SwingUtilities.invokeLater(canvas::repaint);
    }

    public String showModalBlocking(String title, String message, boolean isError, List<ModalAction> actions) {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<String> selected = new AtomicReference<>("close");
        Color indicator = isError ? new Color(0xDC, 0x26, 0x26) : new Color(0xD9, 0x77, 0x06);

        SwingUtilities.invokeLater(() -> {
            modalOverlay.removeAll();

            JPanel card = new JPanel(new BorderLayout(0, 10)) {
                @Override
                protected void paintComponent(Graphics g) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g2.setColor(CARD_SURFACE);
                    g2.fillRoundRect(0, 0, getWidth(), getHeight(), 14, 14);
                    g2.setColor(BORDER_SUBTLE);
                    g2.setStroke(new BasicStroke(1f));
                    g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 14, 14);
                    g2.dispose();
                }
            };
            card.setOpaque(false);
            card.setBorder(new EmptyBorder(16, 18, 14, 18));

            JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
            header.setOpaque(false);
            JPanel dot = new JPanel() {
                @Override
                protected void paintComponent(Graphics g) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g2.setColor(indicator);
                    g2.fillOval(0, 3, 8, 8);
                    g2.dispose();
                }
            };
            dot.setOpaque(false);
            dot.setPreferredSize(new Dimension(8, 14));
            header.add(dot);

            JLabel titleLbl = new JLabel(title);
            titleLbl.setForeground(TEXT_PRIMARY);
            titleLbl.setFont(modernFont(Font.BOLD, 14f));
            header.add(titleLbl);
            card.add(header, BorderLayout.NORTH);

            JTextArea body = new JTextArea(message);
            body.setEditable(false);
            body.setFocusable(false);
            body.setLineWrap(true);
            body.setWrapStyleWord(true);
            body.setOpaque(false);
            body.setForeground(TEXT_SECONDARY);
            body.setFont(modernFont(Font.PLAIN, 12f));
            body.setBorder(new EmptyBorder(4, 2, 4, 2));
            card.add(body, BorderLayout.CENTER);

            JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
            btnRow.setOpaque(false);
            for (ModalAction action : actions) {
                Color bg = action.primary() ? accentColor : BTN_SECONDARY;
                Color fg = action.primary() ? contrastTextFor(bg) : TEXT_PRIMARY;
                JButton btn = createFlatButton(action.label(), bg, fg);
                btn.addActionListener(ev -> {
                    selected.set(action.id());
                    modalOverlay.setVisible(false);
                    modalOverlay.removeAll();
                    latch.countDown();
                });
                btnRow.add(btn);
            }
            card.add(btnRow, BorderLayout.SOUTH);

            modalOverlay.add(card, BorderLayout.CENTER);
            modalOverlay.setVisible(true);
            modalOverlay.revalidate();
            modalOverlay.repaint();
            frame.toFront();
        });

        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return selected.get();
    }

    public void dispose() {
        runOnEdtAndWait(() -> {
            animTimer.stop();
            frame.setVisible(false);
            frame.dispose();
        });
    }

    private void loadRemoteIconAsync(String url) {
        Thread loader = new Thread(() -> {
            try {
                byte[] bytes = GuardApiClient.downloadPublicBytes(url);
                BufferedImage img = ImageIO.read(new ByteArrayInputStream(bytes));
                if (img != null) {
                    this.centerIcon = img;
                    SwingUtilities.invokeLater(canvas::repaint);
                }
            } catch (Exception ignored) {
            }
        }, "xplixguard-icon");
        loader.setDaemon(true);
        loader.start();
    }

    public static Color parseHexColor(String hex) {
        if (hex == null) return null;
        String clean = hex.trim();
        if (clean.startsWith("#")) clean = clean.substring(1);
        if (clean.length() != 6) return null;
        try {
            return new Color(Integer.parseInt(clean, 16));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static Color contrastTextFor(Color bg) {
        double lum = (0.299 * bg.getRed() + 0.587 * bg.getGreen() + 0.114 * bg.getBlue()) / 255.0;
        return lum > 0.62 ? new Color(0x11, 0x13, 0x18) : TEXT_PRIMARY;
    }

    public static void openUrlSafely(String url) {
        if (url == null || url.isBlank()) return;
        String trimmed = url.trim();
        if (!trimmed.startsWith("https://") && !trimmed.startsWith("http://")) return;
        try {
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(URI.create(trimmed));
            } else {
                new ProcessBuilder("xdg-open", trimmed).start();
            }
        } catch (Exception ignored) {
        }
    }

    public static void openDirectorySafely(Path dir) {
        if (dir == null) return;
        try {
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.OPEN)) {
                Desktop.getDesktop().open(dir.toFile());
            } else {
                new ProcessBuilder("xdg-open", dir.toAbsolutePath().toString()).start();
            }
        } catch (Exception ignored) {
        }
    }

    private static JButton createFlatButton(String text, Color baseColor, Color textColor) {
        JButton btn = new JButton(text) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                Color bg = getModel().isPressed() ? baseColor.darker()
                        : getModel().isRollover() ? blend(baseColor, Color.WHITE, 0.08f)
                        : baseColor;
                g2.setColor(bg);
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
                g2.dispose();
                super.paintComponent(g);
            }
        };
        btn.setFont(modernFont(Font.BOLD, 12f));
        btn.setForeground(textColor);
        btn.setOpaque(false);
        btn.setContentAreaFilled(false);
        btn.setBorderPainted(false);
        btn.setFocusPainted(false);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setBorder(new EmptyBorder(7, 14, 7, 14));
        return btn;
    }

    private static Color blend(Color a, Color b, float ratio) {
        int r = Math.min(255, Math.round(a.getRed() * (1 - ratio) + b.getRed() * ratio));
        int g = Math.min(255, Math.round(a.getGreen() * (1 - ratio) + b.getGreen() * ratio));
        int bl = Math.min(255, Math.round(a.getBlue() * (1 - ratio) + b.getBlue() * ratio));
        return new Color(r, g, bl);
    }

    private static Font modernFont(int style, float size) {
        return new Font(Font.SANS_SERIF, style, Math.round(size));
    }

    private static void runOnEdtAndWait(Runnable task) {
        if (SwingUtilities.isEventDispatchThread()) {
            task.run();
            return;
        }
        try {
            SwingUtilities.invokeAndWait(task);
        } catch (Exception ignored) {
        }
    }

    private final class SplashCanvas extends JPanel {
        SplashCanvas() {
            setOpaque(true);
            setBackground(BG_SURFACE);
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC);
            g2.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);

            int w = getWidth();
            int h = getHeight();
            Color accent = accentColor;

            // 1. Fondo plano sólido (sin degradados ni brillos)
            g2.setColor(BG_SURFACE);
            g2.fillRect(0, 0, w, h);

            // 2. Ícono grande centrado con flotación suave (±3 px)
            double floatOffset = Math.sin(animTick) * 3.0;
            int iconX = (w - ICON_SIZE) / 2;
            int iconY = 34 + (int) Math.round(floatOffset);

            // Sombra plana sutil debajo del ícono flotante
            int shadowW = (int) Math.round(54 - floatOffset * 1.4);
            int shadowX = (w - shadowW) / 2;
            g2.setColor(new Color(0, 0, 0, 75));
            g2.fillOval(shadowX, 34 + ICON_SIZE + 8, shadowW, 7);

            BufferedImage icon = centerIcon;
            if (icon != null) {
                drawFloatingImageIcon(g2, icon, iconX, iconY, ICON_SIZE);
            } else {
                drawMinimalShieldIcon(g2, iconX, iconY, ICON_SIZE, accent);
            }

            // 3. Nombre de marca centrado
            g2.setColor(TEXT_PRIMARY);
            g2.setFont(modernFont(Font.BOLD, 17f));
            drawCenteredString(g2, brandName, w, 158);

            // 4. Estado actual centrado
            g2.setColor(TEXT_SECONDARY);
            g2.setFont(modernFont(Font.PLAIN, 12f));
            drawCenteredString(g2, statusText, w, 180);

            // 5. Detalle secundario centrado
            g2.setColor(TEXT_MUTED);
            g2.setFont(modernFont(Font.PLAIN, 11f));
            String footerDetail = targetProgress >= 0
                    ? detailText + "  •  " + Math.round(displayedProgress) + "%"
                    : detailText;
            drawCenteredString(g2, footerDetail, w, 198);

            // 6. Barra de progreso delgada y plana (sin degradado)
            int padX = 36;
            int barW = w - padX * 2;
            int barH = 4;
            int barY = h - 38;

            g2.setColor(TRACK_BG);
            g2.fillRoundRect(padX, barY, barW, barH, barH, barH);

            g2.setColor(accent);
            if (targetProgress < 0) {
                int pillW = barW / 3;
                float cycle = (float) ((Math.sin(animTick * 1.1) + 1.0) * 0.5);
                int pillX = padX + Math.round(cycle * (barW - pillW));
                g2.fillRoundRect(pillX, barY, pillW, barH, barH, barH);
            } else if (displayedProgress > 0.5f) {
                int fillW = Math.max(barH, Math.round((displayedProgress / 100f) * barW));
                g2.fillRoundRect(padX, barY, Math.min(barW, fillW), barH, barH, barH);
            }

            // 7. Borde plano sutil de 1px
            g2.setColor(BORDER_SUBTLE);
            g2.setStroke(new BasicStroke(1f));
            g2.drawRoundRect(0, 0, w - 1, h - 1, CORNER_ARC, CORNER_ARC);

            g2.dispose();
        }

        private void drawFloatingImageIcon(Graphics2D g2, BufferedImage img, int x, int y, int size) {
            // Contenedor plano sutil detrás del ícono
            g2.setColor(CARD_SURFACE);
            g2.fillRoundRect(x, y, size, size, ICON_ARC, ICON_ARC);

            Shape oldClip = g2.getClip();
            g2.setClip(new RoundRectangle2D.Double(x, y, size, size, ICON_ARC, ICON_ARC));

            // Escala cover limpia centrada dentro del cuadrado
            double ratio = (double) img.getWidth() / img.getHeight();
            int drawW, drawH, dx, dy;
            if (ratio > 1.0) {
                drawH = size;
                drawW = (int) Math.round(size * ratio);
                dx = x - (drawW - size) / 2;
                dy = y;
            } else {
                drawW = size;
                drawH = (int) Math.round(size / ratio);
                dx = x;
                dy = y - (drawH - size) / 2;
            }
            g2.drawImage(img, dx, dy, drawW, drawH, null);
            g2.setClip(oldClip);

            g2.setColor(BORDER_SUBTLE);
            g2.setStroke(new BasicStroke(1f));
            g2.drawRoundRect(x, y, size - 1, size - 1, ICON_ARC, ICON_ARC);
        }

        private void drawMinimalShieldIcon(Graphics2D g2, int x, int y, int size, Color accent) {
            g2.setColor(CARD_SURFACE);
            g2.fillRoundRect(x, y, size, size, ICON_ARC, ICON_ARC);
            g2.setColor(BORDER_SUBTLE);
            g2.setStroke(new BasicStroke(1f));
            g2.drawRoundRect(x, y, size - 1, size - 1, ICON_ARC, ICON_ARC);

            double cx = x + size / 2.0;
            double top = y + size * 0.22;
            double mid = y + size * 0.56;
            double bot = y + size * 0.80;
            double halfW = size * 0.24;

            Path2D shield = new Path2D.Double();
            shield.moveTo(cx, top);
            shield.lineTo(cx + halfW, top + size * 0.09);
            shield.lineTo(cx + halfW, mid);
            shield.quadTo(cx + halfW * 0.85, bot - size * 0.04, cx, bot);
            shield.quadTo(cx - halfW * 0.85, bot - size * 0.04, cx - halfW, mid);
            shield.lineTo(cx - halfW, top + size * 0.09);
            shield.closePath();

            g2.setColor(accent);
            g2.fill(shield);

            g2.setColor(contrastTextFor(accent));
            g2.setStroke(new BasicStroke(2.4f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g2.drawLine((int) (cx - 7), (int) (mid - 1), (int) (cx - 1), (int) (mid + 5));
            g2.drawLine((int) (cx - 1), (int) (mid + 5), (int) (cx + 8), (int) (mid - 6));
        }

        private void drawCenteredString(Graphics2D g2, String text, int containerWidth, int y) {
            if (text == null || text.isEmpty()) return;
            FontMetrics fm = g2.getFontMetrics();
            int maxW = containerWidth - 48;
            String draw = text;
            if (fm.stringWidth(draw) > maxW) {
                while (draw.length() > 3 && fm.stringWidth(draw + "...") > maxW) {
                    draw = draw.substring(0, draw.length() - 1);
                }
                draw = draw + "...";
            }
            int x = (containerWidth - fm.stringWidth(draw)) / 2;
            g2.drawString(draw, x, y);
        }
    }
}
