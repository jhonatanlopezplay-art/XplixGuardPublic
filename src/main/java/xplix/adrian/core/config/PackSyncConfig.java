package xplix.adrian.core.config;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonSyntaxException;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

public record PackSyncConfig(
        String apiBase,
        String packCode,
        String packToken,
        String signingPublicKey
) {
    private static final Gson GSON = new Gson();
    public static final String FILE_NAME = "pack-sync.json";

    public boolean hasSigningPublicKey() {
        return signingPublicKey != null && !signingPublicKey.isBlank();
    }

    public static Path resolvePath(Path gameDir) {
        return gameDir.resolve("mods").resolve(FILE_NAME);
    }

    public static Optional<PackSyncConfig> load(Path gameDir) throws ConfigException {
        Path file = resolvePath(gameDir);
        if (!Files.exists(file)) {
            return Optional.empty();
        }

        JsonObject obj;
        try {
            String raw = Files.readString(file, StandardCharsets.UTF_8);
            obj = GSON.fromJson(raw, JsonObject.class);
        } catch (IOException | JsonSyntaxException e) {
            throw new ConfigException("pack-sync.json inválido o ilegible.", e);
        }

        if (obj == null) {
            throw new ConfigException("pack-sync.json está vacío.");
        }

        String api = readRequiredString(obj, "api");
        String packCode = readRequiredString(obj, "pack_code");
        String packToken = readRequiredString(obj, "pack_token");
        String signingPub = readOptionalString(obj, "signing_public_key");

        String normalizedApi = normalizeAndValidateApiBase(api);
        return Optional.of(new PackSyncConfig(normalizedApi, packCode, packToken, signingPub));
    }

    private static String readRequiredString(JsonObject obj, String field) throws ConfigException {
        if (!obj.has(field) || obj.get(field).isJsonNull() || !obj.get(field).isJsonPrimitive()) {
            throw new ConfigException("pack-sync.json incompleto (falta \"" + field + "\").");
        }
        String value = obj.get(field).getAsString().trim();
        if (value.isEmpty()) {
            throw new ConfigException("pack-sync.json tiene el campo \"" + field + "\" vacío.");
        }
        return value;
    }

    private static String readOptionalString(JsonObject obj, String field) {
        if (!obj.has(field) || obj.get(field).isJsonNull() || !obj.get(field).isJsonPrimitive()) {
            return null;
        }
        String value = obj.get(field).getAsString().trim();
        return value.isEmpty() ? null : value;
    }

    private static String normalizeAndValidateApiBase(String rawApi) throws ConfigException {
        String trimmed = rawApi.endsWith("/") ? rawApi.substring(0, rawApi.length() - 1) : rawApi;
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException e) {
            throw new ConfigException("La URL \"api\" en pack-sync.json no es válida.", e);
        }

        String scheme = uri.getScheme();
        String host = uri.getHost();
        if (scheme == null || host == null) {
            throw new ConfigException("La URL \"api\" en pack-sync.json debe incluir protocolo y host.");
        }

        boolean isHttps = "https".equalsIgnoreCase(scheme);
        boolean isLocalHttp = "http".equalsIgnoreCase(scheme)
                && ("localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host) || "::1".equals(host));

        if (!isHttps && !isLocalHttp) {
            throw new ConfigException("La URL \"api\" debe usar HTTPS (solo se permite HTTP en localhost para pruebas).");
        }
        return trimmed;
    }

    public static final class ConfigException extends Exception {
        public ConfigException(String message) {
            super(message);
        }

        public ConfigException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
