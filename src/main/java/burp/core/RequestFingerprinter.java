package burp.core;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * RequestFingerprinter (§1.1 v2.1.1):
 * Builds role-aware, normalized SHA-256 fingerprints so identical functional requests
 * produce high cache hit rates while distinct auth identities (BOLA/IDOR) stay separated.
 * Raw tokens and cookie values are NEVER placed directly in hashes or logs.
 */
public final class RequestFingerprinter {
    public static final String PROMPT_VERSION = "v2.2";

    private static final Pattern NUMERIC_SEGMENT_RE = Pattern.compile("^\\d+$");
    private static final Pattern UUID_RE = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    );
    private static final Pattern LONG_HEX_RE = Pattern.compile("^[0-9a-fA-F]{16,}$");
    private static final Pattern NUMBER_VAL_RE = Pattern.compile("^-?\\d+(?:\\.\\d+)?$");
    private static final Pattern EMAIL_RE = Pattern.compile("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$");
    private static final Pattern JWT_RE = Pattern.compile("^[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}$");
    private static final Pattern URL_RE = Pattern.compile("(?i)^https?://\\S+$");
    private static final Pattern BASE64_RE = Pattern.compile("^[A-Za-z0-9+/=_-]{16,}$");
    private static final Pattern JSON_KV_RE = Pattern.compile(
            "\"([^\"\\\\]+)\"\\s*:\\s*(?:\"((?:[^\"\\\\]|\\\\.)*)\"|(-?\\d+(?:\\.\\d+)?|true|false|null))"
    );

    /**
     * Volatile analytics/tracking cookie prefixes ignored in AUTH_IDENTITY
     * so rotating tracking cookies do not cause cache misses while session/auth cookies remain hashed.
     */
    private static final List<String> IGNORED_ANALYTICS_COOKIE_PREFIXES = List.of(
            "_ga", "_gid", "_gat", "_fbp", "_fbc", "_hj", "utm_", "mp_", "cf_", "__cf"
    );

    private static final Set<String> IGNORED_HEADERS = Set.of(
            "date", "x-request-id", "x-correlation-id", "user-agent",
            "accept-encoding", "content-length", "accept-language", "connection", "host"
    );

    public record FingerprintResult(
            String sha256Hex,
            String shortHex,
            String normalizedPath,
            String authIdentity,
            String debounceKey
    ) {
    }

    private RequestFingerprinter() {
    }

    public static FingerprintResult fromRawHttpRequest(String mode, String model, String rawHttpRequest) {
        return fromRawHttpRequest(mode, model, PROMPT_VERSION, rawHttpRequest);
    }

    public static FingerprintResult fromRawHttpRequest(
            String mode,
            String model,
            String promptVersion,
            String rawHttpRequest
    ) {
        ParsedHttp parsed = parseRawHttp(rawHttpRequest);
        return compute(
                mode,
                promptVersion,
                model,
                parsed.host,
                parsed.method,
                parsed.path,
                parsed.query,
                parsed.authorizationHeader,
                parsed.cookieHeader,
                parsed.contentType,
                parsed.body
        );
    }

    public static FingerprintResult compute(
            String mode,
            String promptVersion,
            String model,
            String host,
            String method,
            String rawPath,
            String rawQuery,
            String authorizationHeader,
            String cookieHeader,
            String contentType,
            String body
    ) {
        String normMode = safeUpper(mode, "ANALYZE");
        String normPromptVer = (promptVersion == null || promptVersion.isBlank()) ? PROMPT_VERSION : promptVersion.trim();
        String normModel = (model == null || model.isBlank()) ? "default" : model.trim();
        String normHost = (host == null ? "" : host.trim().toLowerCase(Locale.ROOT));
        String normMethod = safeUpper(method, "GET");
        String normPath = normalizePath(rawPath);
        String authId = computeAuthIdentity(authorizationHeader, cookieHeader);
        String normQuery = normalizeQuery(rawQuery);
        String normBody = normalizeBody(contentType, body);

        String canonical = String.join("\n",
                "MODE:" + normMode,
                "PROMPT_VERSION:" + normPromptVer,
                "MODEL:" + normModel,
                "HOST:" + normHost,
                "METHOD:" + normMethod,
                "PATH:" + normPath,
                "AUTH_IDENTITY:" + authId,
                "QUERY:" + normQuery,
                "BODY:" + normBody
        );

        String fullHash = sha256Hex(canonical);
        String shortHash = fullHash.substring(0, 12);
        String debounceKey = normMethod + " " + normHost + normPath + "|" + authId;
        return new FingerprintResult(fullHash, shortHash, normPath, authId, debounceKey);
    }

    public static String normalizePath(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            return "/";
        }
        String pathOnly = rawPath.trim();
        int qIdx = pathOnly.indexOf('?');
        if (qIdx >= 0) {
            pathOnly = pathOnly.substring(0, qIdx);
        }
        if (!pathOnly.startsWith("/")) {
            try {
                URI uri = URI.create(pathOnly);
                if (uri.getRawPath() != null && !uri.getRawPath().isEmpty()) {
                    pathOnly = uri.getRawPath();
                }
            } catch (IllegalArgumentException ignored) {
                pathOnly = "/" + pathOnly;
            }
        }
        String[] segments = pathOnly.split("/", -1);
        StringBuilder sb = new StringBuilder(pathOnly.length());
        for (int i = 0; i < segments.length; i++) {
            if (i > 0) {
                sb.append('/');
            }
            String seg = segments[i];
            if (seg.isEmpty()) {
                continue;
            }
            if (NUMERIC_SEGMENT_RE.matcher(seg).matches()) {
                sb.append("{n}");
            } else if (UUID_RE.matcher(seg).matches()) {
                sb.append("{u}");
            } else if (LONG_HEX_RE.matcher(seg).matches()) {
                sb.append("{h}");
            } else {
                sb.append(seg);
            }
        }
        return sb.isEmpty() ? "/" : sb.toString();
    }

    /**
     * Computes 12-hex AUTH_IDENTITY hash from lower(Authorization) + sorted non-analytics cookies.
     * Raw secrets never leave this method.
     */
    public static String computeAuthIdentity(String authorizationHeader, String cookieHeader) {
        String authNorm = authorizationHeader == null ? "" : authorizationHeader.trim().toLowerCase(Locale.ROOT);
        Map<String, String> sortedCookies = new TreeMap<>();
        if (cookieHeader != null && !cookieHeader.isBlank()) {
            String[] pairs = cookieHeader.split(";");
            for (String pair : pairs) {
                int eq = pair.indexOf('=');
                if (eq <= 0) {
                    continue;
                }
                String name = pair.substring(0, eq).trim();
                String val = pair.substring(eq + 1).trim();
                if (name.isEmpty() || isIgnoredAnalyticsCookie(name)) {
                    continue;
                }
                sortedCookies.put(name.toLowerCase(Locale.ROOT), sha256Hex(val));
            }
        }

        if (authNorm.isEmpty() && sortedCookies.isEmpty()) {
            return "anon";
        }

        StringBuilder material = new StringBuilder();
        material.append(authNorm).append('|');
        for (Map.Entry<String, String> entry : sortedCookies.entrySet()) {
            material.append(entry.getKey()).append(':').append(entry.getValue()).append(';');
        }
        return sha256Hex(material.toString()).substring(0, 12);
    }

    private static boolean isIgnoredAnalyticsCookie(String cookieName) {
        String lower = cookieName.toLowerCase(Locale.ROOT);
        for (String prefix : IGNORED_ANALYTICS_COOKIE_PREFIXES) {
            if (lower.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    public static String normalizeQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isBlank()) {
            return "";
        }
        List<String> items = new ArrayList<>();
        String[] pairs = rawQuery.split("&");
        for (String pair : pairs) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String name = eq >= 0 ? urlDecodeSafe(pair.substring(0, eq)) : urlDecodeSafe(pair);
            String val = eq >= 0 ? urlDecodeSafe(pair.substring(eq + 1)) : "";
            items.add(name + ":" + classifyType(val) + ":" + lengthBucket(val));
        }
        Collections.sort(items);
        return String.join("&", items);
    }

    public static String normalizeBody(String contentType, String body) {
        String normCt = normalizeContentType(contentType);
        if (body == null || body.isBlank()) {
            return normCt + "|EMPTY";
        }

        List<String> fields = new ArrayList<>();
        if (normCt.contains("application/x-www-form-urlencoded")) {
            for (String pair : body.trim().split("&")) {
                if (pair.isEmpty()) {
                    continue;
                }
                int eq = pair.indexOf('=');
                String name = eq >= 0 ? urlDecodeSafe(pair.substring(0, eq)) : urlDecodeSafe(pair);
                String val = eq >= 0 ? urlDecodeSafe(pair.substring(eq + 1)) : "";
                fields.add(name + ":" + classifyType(val) + ":" + lengthBucket(val));
            }
        } else if (normCt.contains("json") || body.trim().startsWith("{")) {
            Matcher m = JSON_KV_RE.matcher(body);
            while (m.find()) {
                String key = m.group(1);
                String val = m.group(2) != null ? m.group(2) : (m.group(3) != null ? m.group(3) : "");
                fields.add(key + ":" + classifyType(val) + ":" + lengthBucket(val));
            }
        }

        if (fields.isEmpty()) {
            String trimmed = body.trim();
            return normCt + "|raw:" + classifyType(trimmed) + ":" + lengthBucket(trimmed);
        }
        Collections.sort(fields);
        return normCt + "|" + String.join(",", fields);
    }

    public static String classifyType(String value) {
        if (value == null || value.isEmpty()) {
            return "EMPTY";
        }
        String v = value.trim();
        if (v.isEmpty()) {
            return "EMPTY";
        }
        if (NUMBER_VAL_RE.matcher(v).matches()) {
            return "NUM";
        }
        if (UUID_RE.matcher(v).matches()) {
            return "UUID";
        }
        if (JWT_RE.matcher(v).matches()) {
            return "JWT";
        }
        if (EMAIL_RE.matcher(v).matches()) {
            return "EMAIL";
        }
        if (URL_RE.matcher(v).matches()) {
            return "URL";
        }
        if (v.startsWith("/") || v.contains("../") || v.contains("..\\")) {
            return "PATH";
        }
        if (BASE64_RE.matcher(v).matches() && (v.endsWith("=") || v.length() >= 24)) {
            return "B64";
        }
        return "STR";
    }

    public static String lengthBucket(String value) {
        int len = value == null ? 0 : value.length();
        if (len == 0) {
            return "0";
        }
        if (len <= 8) {
            return "1-8";
        }
        if (len <= 32) {
            return "9-32";
        }
        if (len <= 128) {
            return "33-128";
        }
        if (len <= 512) {
            return "129-512";
        }
        return ">512";
    }

    public static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest((input == null ? "" : input).getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(Character.forDigit((b >>> 4) & 0xF, 16));
                hex.append(Character.forDigit(b & 0xF, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in JDK", e);
        }
    }

    private record ParsedHttp(
            String method,
            String host,
            String path,
            String query,
            String authorizationHeader,
            String cookieHeader,
            String contentType,
            String body
    ) {
    }

    private static ParsedHttp parseRawHttp(String raw) {
        if (raw == null || raw.isBlank()) {
            return new ParsedHttp("GET", "", "/", "", "", "", "", "");
        }
        int sepIdx = raw.indexOf("\r\n\r\n");
        int sepLen = 4;
        if (sepIdx < 0) {
            sepIdx = raw.indexOf("\n\n");
            sepLen = 2;
        }
        String head = sepIdx >= 0 ? raw.substring(0, sepIdx) : raw;
        String body = sepIdx >= 0 ? raw.substring(sepIdx + sepLen) : "";

        String[] lines = head.split("\\r?\\n");
        String method = "GET";
        String target = "/";
        if (lines.length > 0) {
            String[] parts = lines[0].trim().split("\\s+");
            if (parts.length >= 2) {
                method = parts[0];
                target = parts[1];
            }
        }

        String path = target;
        String query = "";
        int qIdx = target.indexOf('?');
        if (qIdx >= 0) {
            path = target.substring(0, qIdx);
            query = target.substring(qIdx + 1);
        }

        String host = "";
        String auth = "";
        StringBuilder cookies = new StringBuilder();
        String contentType = "";
        Map<String, String> ignoredTracker = new LinkedHashMap<>();

        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String headerName = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String headerVal = line.substring(colon + 1).trim();

            if ("host".equals(headerName)) {
                host = headerVal;
            } else if ("authorization".equals(headerName)) {
                auth = headerVal;
            } else if ("cookie".equals(headerName)) {
                if (!cookies.isEmpty()) {
                    cookies.append("; ");
                }
                cookies.append(headerVal);
            } else if ("content-type".equals(headerName)) {
                contentType = headerVal;
            } else if (IGNORED_HEADERS.contains(headerName)) {
                ignoredTracker.put(headerName, "");
            }
        }

        if (host.isEmpty() && (target.startsWith("http://") || target.startsWith("https://"))) {
            try {
                URI uri = URI.create(target);
                if (uri.getHost() != null) {
                    host = uri.getHost() + (uri.getPort() > 0 ? ":" + uri.getPort() : "");
                }
            } catch (IllegalArgumentException ignored) {
            }
        }

        return new ParsedHttp(method, host, path, query, auth, cookies.toString(), contentType, body);
    }

    private static String normalizeContentType(String ct) {
        if (ct == null || ct.isBlank()) {
            return "";
        }
        int semi = ct.indexOf(';');
        String base = semi >= 0 ? ct.substring(0, semi) : ct;
        return base.trim().toLowerCase(Locale.ROOT);
    }

    private static String urlDecodeSafe(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            return s;
        }
    }

    private static String safeUpper(String val, String fallback) {
        return (val == null || val.isBlank()) ? fallback : val.trim().toUpperCase(Locale.ROOT);
    }
}
