package burp.core;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Security utilities for masking sensitive credentials/tokens/cookies
 * and safe zero-dependency JSON encoding/decoding.
 */
public final class Sanitizer {
    private static final Pattern SENSITIVE_HEADER_PATTERN = Pattern.compile(
            "(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|x-session-token)\\s*:\\s*([^\\r\\n]+)"
    );
    private static final Pattern SENSITIVE_JSON_PATTERN = Pattern.compile(
            "(?i)(\"(?:password|passwd|pwd|secret|token|access_token|refresh_token|api_key|apikey|client_secret|private_key|session_id|sessionid)\"\\s*:\\s*\")([^\"]*)(\")"
    );
    private static final Pattern SENSITIVE_KV_PATTERN = Pattern.compile(
            "(?i)(\\b(?:password|passwd|pwd|secret|token|access_token|refresh_token|api_key|apikey|client_secret|session_id|sessionid)=)([^&\\s\\r\\n]+)"
    );
    private static final Pattern SENSITIVE_BEARER_PATTERN = Pattern.compile(
            "(?i)(\\bBearer\\s+)([A-Za-z0-9._~+/=-]{8,})"
    );

    private Sanitizer() {
    }

    public static String maskSecret(String value) {
        if (value == null || value.isBlank()) {
            return "";
        }
        String trimmed = value.trim();
        if (trimmed.length() <= 6) {
            return "***[MASKED]";
        }
        return trimmed.substring(0, 3) + "***" + trimmed.substring(trimmed.length() - 2) + "[MASKED]";
    }

    public static String sanitizeHttpText(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String masked = replaceGroup(SENSITIVE_HEADER_PATTERN, raw, m ->
                m.group(1) + ": " + maskSecret(m.group(2))
        );
        masked = replaceGroup(SENSITIVE_JSON_PATTERN, masked, m ->
                m.group(1) + maskSecret(m.group(2)) + m.group(3)
        );
        masked = replaceGroup(SENSITIVE_KV_PATTERN, masked, m ->
                m.group(1) + maskSecret(m.group(2))
        );
        masked = replaceGroup(SENSITIVE_BEARER_PATTERN, masked, m ->
                m.group(1) + maskSecret(m.group(2))
        );
        return masked;
    }

    private interface MatchReplacer {
        String replace(Matcher matcher);
    }

    private static String replaceGroup(Pattern pattern, String input, MatchReplacer replacer) {
        Matcher m = pattern.matcher(input);
        StringBuilder sb = new StringBuilder(input.length());
        while (m.find()) {
            m.appendReplacement(sb, Matcher.quoteReplacement(replacer.replace(m)));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /**
     * Escapes a Java String strictly according to RFC 8259 JSON string rules.
     */
    public static String jsonEscape(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    /**
     * Extracts a JSON string value for the given key without external JSON libraries.
     */
    public static String extractJsonString(String json, String key) {
        if (json == null || key == null) {
            return "";
        }
        String needle = "\"" + key + "\"";
        int idx = json.indexOf(needle);
        while (idx >= 0) {
            int pos = idx + needle.length();
            while (pos < json.length() && Character.isWhitespace(json.charAt(pos))) {
                pos++;
            }
            if (pos < json.length() && json.charAt(pos) == ':') {
                pos++;
                while (pos < json.length() && Character.isWhitespace(json.charAt(pos))) {
                    pos++;
                }
                if (pos < json.length() && json.charAt(pos) == '"') {
                    return readJsonString(json, pos + 1);
                }
                return "";
            }
            idx = json.indexOf(needle, idx + needle.length());
        }
        return "";
    }

    /**
     * Extracts a non-negative integer field from a flat JSON object, or -1 if absent.
     */
    public static long extractJsonLong(String json, String key) {
        if (json == null || key == null) {
            return -1L;
        }
        String needle = "\"" + key + "\"";
        int idx = json.indexOf(needle);
        while (idx >= 0) {
            int pos = idx + needle.length();
            while (pos < json.length() && Character.isWhitespace(json.charAt(pos))) {
                pos++;
            }
            if (pos < json.length() && json.charAt(pos) == ':') {
                pos++;
                while (pos < json.length() && Character.isWhitespace(json.charAt(pos))) {
                    pos++;
                }
                int start = pos;
                while (pos < json.length() && Character.isDigit(json.charAt(pos))) {
                    pos++;
                }
                if (pos > start) {
                    try {
                        return Long.parseLong(json.substring(start, pos));
                    } catch (NumberFormatException ignored) {
                        return -1L;
                    }
                }
                return -1L;
            }
            idx = json.indexOf(needle, idx + needle.length());
        }
        return -1L;
    }

    private static String readJsonString(String json, int start) {
        StringBuilder sb = new StringBuilder();
        int i = start;
        while (i < json.length()) {
            char c = json.charAt(i++);
            if (c == '"') {
                return sb.toString();
            }
            if (c == '\\' && i < json.length()) {
                char esc = json.charAt(i++);
                switch (esc) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (i + 4 <= json.length()) {
                            String hex = json.substring(i, i + 4);
                            try {
                                sb.append((char) Integer.parseInt(hex, 16));
                                i += 4;
                            } catch (NumberFormatException ignored) {
                                sb.append("\\u").append(hex);
                                i += 4;
                            }
                        }
                    }
                    default -> sb.append(esc);
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
