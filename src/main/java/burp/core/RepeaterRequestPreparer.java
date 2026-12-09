package burp.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Pure-Java helper for Feature #8 (Open in Repeater with Auth Header Option & Diff Preview).
 * Never mutates payloads offensively — strictly helps pentesters inspect original requests
 * or strip auth headers cleanly to verify access control / remediation in Burp Repeater.
 */
public final class RepeaterRequestPreparer {
    public static final Set<String> AUTH_HEADER_NAMES = Set.of(
            "authorization",
            "proxy-authorization",
            "cookie",
            "x-auth-token",
            "x-api-key",
            "x-session-token"
    );

    private static final int MAX_TAB_NAME_LEN = 36;

    private RepeaterRequestPreparer() {
    }

    public static boolean isAuthHeader(String headerName) {
        if (headerName == null || headerName.isBlank()) {
            return false;
        }
        return AUTH_HEADER_NAMES.contains(headerName.trim().toLowerCase(Locale.ROOT));
    }

    public static String buildTabName(String method, String normalizedPath) {
        String m = (method == null || method.isBlank()) ? "HTTP" : method.trim().toUpperCase(Locale.ROOT);
        String p = (normalizedPath == null || normalizedPath.isBlank()) ? "/" : normalizedPath.trim();
        String full = "BurpAI-" + m + "-" + p;
        if (full.length() <= MAX_TAB_NAME_LEN) {
            return full;
        }
        return full.substring(0, MAX_TAB_NAME_LEN - 3) + "...";
    }

    /**
     * Generates a sanitized unified-style diff preview showing which auth headers
     * will be preserved (=) or stripped (-) before opening in Burp Repeater.
     * Always masks sensitive values so credentials are safe during demos/recordings.
     */
    public static String buildDiffPreview(String rawOrSanitizedRequest, boolean includeAuthHeaders) {
        if (rawOrSanitizedRequest == null || rawOrSanitizedRequest.isBlank()) {
            return "(Request kosong)";
        }
        String safeReq = Sanitizer.sanitizeHttpText(rawOrSanitizedRequest);
        int sepIdx = safeReq.indexOf("\r\n\r\n");
        if (sepIdx < 0) {
            sepIdx = safeReq.indexOf("\n\n");
        }
        String head = sepIdx >= 0 ? safeReq.substring(0, sepIdx) : safeReq;
        String[] lines = head.split("\\r?\\n");

        List<String> authLines = new ArrayList<>();
        StringBuilder preview = new StringBuilder();
        preview.append("=== PRATINJAU HEADER REPEATER (Secrets Masked) ===\n");
        if (lines.length > 0) {
            preview.append("  ").append(lines[0]).append('\n');
        }

        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String headerName = line.substring(0, colon).trim();
            if (isAuthHeader(headerName)) {
                authLines.add(line);
                if (includeAuthHeaders) {
                    preview.append("= ").append(line).append("  [KEEP]\n");
                } else {
                    preview.append("- ").append(line).append("  [STRIPPED]\n");
                }
            } else {
                preview.append("  ").append(line).append('\n');
            }
        }

        preview.append('\n');
        if (authLines.isEmpty()) {
            preview.append("Info: Tidak ada header autentikasi khusus pada request ini.");
        } else if (includeAuthHeaders) {
            preview.append("Mode: Sertakan ").append(authLines.size())
                    .append(" header autentikasi sesi asli ke Repeater.");
        } else {
            preview.append("Mode: Hapus ").append(authLines.size())
                    .append(" header autentikasi sebelum dibuka di Repeater (cocok untuk uji unauthenticated access control).");
        }
        return preview.toString();
    }
}
