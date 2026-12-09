package burp.core;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * PayloadGuard (§1.3 v2.1.1):
 * - Caps HTTP requests at 64 KB (65,536 bytes) and responses at 256 KB (262,144 bytes).
 * - Skips binary Content-Types (image/*, application/octet-stream, application/zip, font/*, video/*, audio/*).
 */
public final class PayloadGuard {
    public static final int MAX_REQUEST_BYTES = 65_536;
    public static final int MAX_RESPONSE_BYTES = 262_144;

    private static final Pattern CONTENT_TYPE_HEADER_RE = Pattern.compile(
            "(?im)^content-type\\s*:\\s*([^;\\r\\n]+)"
    );

    private static final List<String> BINARY_PREFIXES = List.of(
            "image/",
            "font/",
            "video/",
            "audio/"
    );

    private static final List<String> BINARY_EXACT = List.of(
            "application/octet-stream",
            "application/zip",
            "application/x-zip-compressed"
    );

    public record GuardResult(
            boolean skipped,
            boolean truncated,
            String contentType,
            String text,
            String reason
    ) {
    }

    private PayloadGuard() {
    }

    public static GuardResult guardRequest(String rawRequest) {
        return guard(rawRequest, null, MAX_REQUEST_BYTES);
    }

    public static GuardResult guardRequest(String rawRequest, String explicitContentType) {
        return guard(rawRequest, explicitContentType, MAX_REQUEST_BYTES);
    }

    public static GuardResult guardResponse(String rawResponse) {
        return guard(rawResponse, null, MAX_RESPONSE_BYTES);
    }

    public static GuardResult guardResponse(String rawResponse, String explicitContentType) {
        return guard(rawResponse, explicitContentType, MAX_RESPONSE_BYTES);
    }

    public static boolean isBinaryContentType(String contentType) {
        if (contentType == null || contentType.isBlank()) {
            return false;
        }
        String normalized = normalizeContentType(contentType);
        for (String prefix : BINARY_PREFIXES) {
            if (normalized.startsWith(prefix)) {
                return true;
            }
        }
        for (String exact : BINARY_EXACT) {
            if (normalized.equals(exact)) {
                return true;
            }
        }
        return false;
    }

    public static String extractContentTypeFromRawHttp(String rawHttp) {
        if (rawHttp == null || rawHttp.isEmpty()) {
            return "";
        }
        String headersSection = extractHeadersSection(rawHttp);
        Matcher m = CONTENT_TYPE_HEADER_RE.matcher(headersSection);
        if (m.find()) {
            return normalizeContentType(m.group(1));
        }
        return "";
    }

    private static GuardResult guard(String raw, String explicitContentType, int maxBytes) {
        if (raw == null || raw.isBlank()) {
            return new GuardResult(true, false, "", "", "Payload kosong.");
        }
        String ct = (explicitContentType != null && !explicitContentType.isBlank())
                ? normalizeContentType(explicitContentType)
                : extractContentTypeFromRawHttp(raw);

        if (isBinaryContentType(ct)) {
            return new GuardResult(true, false, ct, "", "Skip binary Content-Type: " + ct);
        }

        byte[] utf8 = raw.getBytes(StandardCharsets.UTF_8);
        if (utf8.length <= maxBytes) {
            return new GuardResult(false, false, ct, raw, "");
        }

        String truncatedText = truncateUtf8Safe(utf8, maxBytes)
                + "\n[…truncated at " + maxBytes + " bytes…]";
        return new GuardResult(false, true, ct, truncatedText, "Truncated at " + maxBytes + " bytes");
    }

    private static String truncateUtf8Safe(byte[] utf8, int maxBytes) {
        if (utf8.length <= maxBytes) {
            return new String(utf8, StandardCharsets.UTF_8);
        }
        int len = maxBytes;
        // Hanya mundur jika byte tepat di posisi potong adalah UTF-8 continuation byte (10xxxxxx)
        if ((utf8[len] & 0xC0) == 0x80) {
            while (len > 0 && (utf8[len - 1] & 0xC0) == 0x80) {
                len--;
            }
            if (len > 0 && (utf8[len - 1] & 0x80) != 0) {
                len--; // buang lead byte dari karakter multi-byte yang terpotong
            }
        }
        return new String(utf8, 0, len, StandardCharsets.UTF_8);
    }

    private static String extractHeadersSection(String rawHttp) {
        int idx = rawHttp.indexOf("\r\n\r\n");
        if (idx >= 0) {
            return rawHttp.substring(0, idx);
        }
        int lfIdx = rawHttp.indexOf("\n\n");
        return lfIdx >= 0 ? rawHttp.substring(0, lfIdx) : rawHttp;
    }

    private static String normalizeContentType(String ct) {
        int semi = ct.indexOf(';');
        String base = semi >= 0 ? ct.substring(0, semi) : ct;
        return base.trim().toLowerCase(Locale.ROOT);
    }
}
