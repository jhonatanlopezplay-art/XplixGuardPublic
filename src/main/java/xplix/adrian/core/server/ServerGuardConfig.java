package xplix.adrian.core.server;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonSyntaxException;
import xplix.adrian.core.logging.GuardLog;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

/**
 * Configuración lado servidor de Minecraft ({@code <serverDir>/config/xplixguard-server.json}).
 * Permite exigir que todo jugador que entre al servidor tenga una sesión activa y verificada
 * de XplixGuard (validada criptográficamente contra el Worker en {@code POST /api/v2/verify-login}).
 */
public record ServerGuardConfig(
        boolean enabled,
        String apiBase,
        String packCode,
        String packToken,
        String kickMessage
) {
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    public static final String FILE_NAME = "xplixguard-server.json";
    private static final String DEFAULT_KICK = "Este servidor requiere XplixGuard activo y verificado para entrar.";

    public static Optional<ServerGuardConfig> loadOrCreateTemplate(Path configDir) {
        Path file = configDir.resolve(FILE_NAME);
        if (!Files.exists(file)) {
            createTemplate(file);
            return Optional.empty();
        }

        try {
            JsonObject obj = GSON.fromJson(Files.readString(file, StandardCharsets.UTF_8), JsonObject.class);
            if (obj == null) return Optional.empty();
            boolean enabled = obj.has("enabled") && obj.get("enabled").getAsBoolean();
            if (!enabled) {
                return Optional.empty();
            }

            String api = readString(obj, "api");
            String packCode = readString(obj, "pack_code");
            String packToken = readString(obj, "pack_token");
            String kick = readString(obj, "kick_message");
            if (kick.isEmpty()) kick = DEFAULT_KICK;

            if (api.isEmpty() || packCode.isEmpty() || packToken.isEmpty()) {
                GuardLog.error("config/xplixguard-server.json está activado pero faltan api/pack_code/pack_token.");
                return Optional.empty();
            }
            if (api.endsWith("/")) {
                api = api.substring(0, api.length() - 1);
            }
            return Optional.of(new ServerGuardConfig(true, api, packCode, packToken, kick));
        } catch (IOException | JsonSyntaxException e) {
            GuardLog.error("No se pudo leer config/xplixguard-server.json.");
            return Optional.empty();
        }
    }

    private static void createTemplate(Path file) {
        try {
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            JsonObject tpl = new JsonObject();
            tpl.addProperty("enabled", false);
            tpl.addProperty("api", "https://tu-worker.workers.dev");
            tpl.addProperty("pack_code", "");
            tpl.addProperty("pack_token", "");
            tpl.addProperty("kick_message", DEFAULT_KICK);
            Files.writeString(file, GSON.toJson(tpl) + "\n", StandardCharsets.UTF_8);
            GuardLog.info("Plantilla creada en config/" + FILE_NAME + " (desactivada por defecto).");
        } catch (IOException ignored) {
        }
    }

    private static String readString(JsonObject obj, String key) {
        if (!obj.has(key) || obj.get(key).isJsonNull() || !obj.get(key).isJsonPrimitive()) return "";
        return obj.get(key).getAsString().trim();
    }
}
