package burp.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java Before vs After HTTP Security Header & Cookie Posture Comparator (Feature #11 — BurpAI Pro v2.1.1).
 *
 * <p>Used by {@code SafeRemediationChecker} to verify whether defensive remediations (HSTS, CSP,
 * X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, CORS hardening,
 * server banner removal, and Set-Cookie flags) actually took effect without sending attack payloads.</p>
 */
public final class HeaderSecurityComparator {
    private static final Pattern STATUS_LINE_RE = Pattern.compile("^HTTP/[0-9.]+\\s+(\\d{3})(?:\\s.*)?$", Pattern.CASE_INSENSITIVE);
    private static final Pattern MAX_AGE_RE = Pattern.compile("(?i)max-age\\s*=\\s*(\\d+)");

    private static final List<String> COMPARED_HEADERS = List.of(
            "Strict-Transport-Security (HSTS)",
            "Content-Security-Policy (CSP)",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Permissions-Policy",
            "Access-Control-Allow-Origin (CORS)",
            "Server / X-Powered-By (Banner Disclosure)",
            "Set-Cookie Flags (Secure / HttpOnly / SameSite)"
    );

    public enum ChangeState {
        IMPROVED("IMPROVED"),
        REGRESSED("REGRESSED"),
        UNCHANGED_SECURE("OK (Unchanged)"),
        UNCHANGED_WEAK("STILL WEAK"),
        UNCHANGED_INFO("INFO");

        private final String label;

        ChangeState(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    public enum OverallOutcome {
        IMPROVED("IMPROVED — Hardening terverifikasi meningkat"),
        REGRESSED("REGRESSED — Ditemukan penurunan proteksi header"),
        MIXED("MIXED — Sebagian membaik, sebagian menurun"),
        UNCHANGED("UNCHANGED — Tidak ada perubahan signifikan pada posture header");

        private final String summary;

        OverallOutcome(String summary) {
            this.summary = summary;
        }

        public String summary() {
            return summary;
        }
    }

    public record HeaderComparison(
            String checkName,
            String beforeSummary,
            String afterSummary,
            ChangeState state,
            String note
    ) {
    }

    public record ComparisonReport(
            int beforeStatusCode,
            int afterStatusCode,
            boolean hadBaselineResponse,
            List<HeaderComparison> comparisons,
            int improvedCount,
            int regressedCount,
            int remainingWeakCount,
            OverallOutcome outcome
    ) {
    }

    private record ParsedResponse(
            int statusCode,
            Map<String, List<String>> headers
    ) {
        String firstHeader(String lowerName) {
            List<String> vals = headers.get(lowerName);
            return (vals == null || vals.isEmpty()) ? "" : vals.get(0);
        }

        List<String> allHeaders(String lowerName) {
            return headers.getOrDefault(lowerName, List.of());
        }
    }

    private HeaderSecurityComparator() {
    }

    public static List<String> comparedHeaderNames() {
        return COMPARED_HEADERS;
    }

    public static boolean isStateChangingMethod(String method) {
        if (method == null || method.isBlank()) {
            return false;
        }
        return switch (method.trim().toUpperCase(Locale.ROOT)) {
            case "POST", "PUT", "PATCH", "DELETE" -> true;
            default -> false;
        };
    }

    public static ComparisonReport compareRawResponses(String beforeRawResponse, String afterRawResponse) {
        boolean hasBaseline = beforeRawResponse != null && !beforeRawResponse.isBlank();
        ParsedResponse before = parseResponse(beforeRawResponse);
        ParsedResponse after = parseResponse(afterRawResponse);

        List<HeaderComparison> rows = new ArrayList<>();
        rows.add(compareHsts(hasBaseline, before, after));
        rows.add(compareCsp(hasBaseline, before, after));
        rows.add(compareXFrameOptions(hasBaseline, before, after));
        rows.add(compareXContentTypeOptions(hasBaseline, before, after));
        rows.add(compareReferrerPolicy(hasBaseline, before, after));
        rows.add(comparePermissionsPolicy(hasBaseline, before, after));
        rows.add(compareCors(hasBaseline, before, after));
        rows.add(compareBannerDisclosure(hasBaseline, before, after));
        rows.add(compareSetCookies(hasBaseline, before, after));

        int improved = 0;
        int regressed = 0;
        int remainingWeak = 0;
        for (HeaderComparison row : rows) {
            switch (row.state()) {
                case IMPROVED -> improved++;
                case REGRESSED -> {
                    regressed++;
                    remainingWeak++;
                }
                case UNCHANGED_WEAK -> remainingWeak++;
                case UNCHANGED_SECURE, UNCHANGED_INFO -> {
                    // no-op
                }
            }
        }

        OverallOutcome outcome;
        if (improved > 0 && regressed == 0) {
            outcome = OverallOutcome.IMPROVED;
        } else if (regressed > 0 && improved == 0) {
            outcome = OverallOutcome.REGRESSED;
        } else if (improved > 0 && regressed > 0) {
            outcome = OverallOutcome.MIXED;
        } else {
            outcome = OverallOutcome.UNCHANGED;
        }

        return new ComparisonReport(
                before.statusCode(),
                after.statusCode(),
                hasBaseline,
                List.copyOf(rows),
                improved,
                regressed,
                remainingWeak,
                outcome
        );
    }

    public static String formatReport(
            String method,
            String url,
            boolean includeAuthHeaders,
            long latencyMs,
            ComparisonReport report
    ) {
        StringBuilder sb = new StringBuilder(1024);
        sb.append("=== BURPAI PRO — GUIDED REMEDIATION RE-CHECK ===\n");
        sb.append("Target       : ").append(method == null ? "HTTP" : method).append(' ').append(url == null ? "-" : url).append('\n');
        sb.append("Auth Headers : ").append(includeAuthHeaders ? "Included (original session)" : "Stripped (unauthenticated)").append('\n');
        sb.append("Latency      : ").append(Math.max(0L, latencyMs)).append(" ms\n");
        sb.append("HTTP Status  : ")
                .append(report.beforeStatusCode() > 0 ? report.beforeStatusCode() : "N/A (no baseline)")
                .append("  -->  ")
                .append(report.afterStatusCode() > 0 ? report.afterStatusCode() : "N/A")
                .append('\n');
        sb.append("Verdict      : ").append(report.outcome().summary()).append('\n');
        sb.append("Summary      : ")
                .append("Improved=").append(report.improvedCount())
                .append(" | Regressed=").append(report.regressedCount())
                .append(" | Remaining Weak=").append(report.remainingWeakCount())
                .append("\n\n");

        if (!report.hadBaselineResponse()) {
            sb.append("[Note] Temuan awal tidak memiliki snapshot HTTP response (mis. berasal dari request-only Auto-Scan).\n")
                    .append("       Hasil di bawah menampilkan posture keamanan response terbaru secara langsung.\n\n");
        }

        sb.append("=== SECURITY HEADER & COOKIE COMPARISON ===\n");
        for (HeaderComparison c : report.comparisons()) {
            sb.append(String.format("[%s] %s%n", c.state().label(), c.checkName()));
            sb.append("  Before : ").append(c.beforeSummary()).append('\n');
            sb.append("  After  : ").append(c.afterSummary()).append('\n');
            if (c.note() != null && !c.note().isBlank()) {
                sb.append("  Note   : ").append(c.note()).append('\n');
            }
        }
        return sb.toString();
    }

    private static HeaderComparison compareHsts(boolean hasBaseline, ParsedResponse before, ParsedResponse after) {
        String bVal = before.firstHeader("strict-transport-security");
        String aVal = after.firstHeader("strict-transport-security");
        int bScore = scoreHsts(bVal);
        int aScore = scoreHsts(aVal);
        return buildComparison(
                "Strict-Transport-Security (HSTS)",
                hasBaseline,
                summarizeHeader(bVal),
                summarizeHeader(aVal),
                bScore,
                aScore,
                2,
                aScore < 2 ? "Disarankan max-age >= 15552000; includeSubDomains" : "HSTS aktif dengan max-age memadai"
        );
    }

    private static int scoreHsts(String val) {
        if (val.isBlank()) {
            return 0;
        }
        Matcher m = MAX_AGE_RE.matcher(val);
        if (m.find()) {
            try {
                long secs = Long.parseLong(m.group(1));
                if (secs >= 15_552_000L) {
                    return 2;
                }
                if (secs > 0) {
                    return 1;
                }
            } catch (NumberFormatException ignored) {
                return 1;
            }
        }
        return 0;
    }

    private static HeaderComparison compareCsp(boolean hasBaseline, ParsedResponse before, ParsedResponse after) {
        String bVal = before.firstHeader("content-security-policy");
        String aVal = after.firstHeader("content-security-policy");
        int bScore = scoreCsp(bVal);
        int aScore = scoreCsp(aVal);
        String note = switch (aScore) {
            case 2 -> "CSP aktif tanpa 'unsafe-inline'/'unsafe-eval'";
            case 1 -> "CSP ada namun masih memuat 'unsafe-inline'/'unsafe-eval' atau wildcard '*'";
            default -> "Header Content-Security-Policy belum terpasang";
        };
        return buildComparison("Content-Security-Policy (CSP)", hasBaseline, summarizeHeader(bVal), summarizeHeader(aVal), bScore, aScore, 2, note);
    }

    private static int scoreCsp(String val) {
        if (val.isBlank()) {
            return 0;
        }
        String lower = val.toLowerCase(Locale.ROOT);
        if (lower.contains("unsafe-inline") || lower.contains("unsafe-eval") || lower.contains("default-src *")) {
            return 1;
        }
        return 2;
    }

    private static HeaderComparison compareXFrameOptions(boolean hasBaseline, ParsedResponse before, ParsedResponse after) {
        String bVal = before.firstHeader("x-frame-options");
        String aVal = after.firstHeader("x-frame-options");
        String aCsp = after.firstHeader("content-security-policy").toLowerCase(Locale.ROOT);
        String bCsp = before.firstHeader("content-security-policy").toLowerCase(Locale.ROOT);
        int bScore = scoreClickjacking(bVal, bCsp);
        int aScore = scoreClickjacking(aVal, aCsp);
        String note = aScore >= 2
                ? "Proteksi anti-clickjacking aktif"
                : "Set X-Frame-Options: DENY/SAMEORIGIN atau CSP frame-ancestors";
        return buildComparison("X-Frame-Options", hasBaseline, summarizeHeader(bVal), summarizeHeader(aVal), bScore, aScore, 2, note);
    }

    private static int scoreClickjacking(String xfo, String lowerCsp) {
        String upper = xfo.trim().toUpperCase(Locale.ROOT);
        if ("DENY".equals(upper) || "SAMEORIGIN".equals(upper) || lowerCsp.contains("frame-ancestors")) {
            return 2;
        }
        return xfo.isBlank() ? 0 : 1;
    }

    private static HeaderComparison compareXContentTypeOptions(boolean hasBaseline, ParsedResponse before, ParsedResponse after) {
        String bVal = before.firstHeader("x-content-type-options");
        String aVal = after.firstHeader("x-content-type-options");
        int bScore = "nosniff".equalsIgnoreCase(bVal.trim()) ? 2 : 0;
        int aScore = "nosniff".equalsIgnoreCase(aVal.trim()) ? 2 : 0;
        return buildComparison(
                "X-Content-Type-Options",
                hasBaseline,
                summarizeHeader(bVal),
                summarizeHeader(aVal),
                bScore,
                aScore,
                2,
                aScore >= 2 ? "MIME sniffing dicegah (nosniff)" : "Tambahkan X-Content-Type-Options: nosniff"
        );
    }

    private static HeaderComparison compareReferrerPolicy(boolean hasBaseline, ParsedResponse before, ParsedResponse after) {
        String bVal = before.firstHeader("referrer-policy");
        String aVal = after.firstHeader("referrer-policy");
        int bScore = scoreReferrerPolicy(bVal);
        int aScore = scoreReferrerPolicy(aVal);
        return buildComparison(
                "Referrer-Policy",
                hasBaseline,
                summarizeHeader(bVal),
                summarizeHeader(aVal),
                bScore,
                aScore,
                2,
                aScore >= 2 ? "Kebijakan Referrer memadai" : "Disarankan strict-origin-when-cross-origin atau no-referrer"
        );
    }

    private static int scoreReferrerPolicy(String val) {
        if (val.isBlank()) {
            return 0;
        }
        String lower = val.trim().toLowerCase(Locale.ROOT);
        if (lower.equals("unsafe-url") || lower.equals("no-referrer-when-downgrade")) {
            return 1;
        }
        return 2;
    }

    private static HeaderComparison comparePermissionsPolicy(boolean hasBaseline, ParsedResponse before, ParsedResponse after) {
        String bVal = before.firstHeader("permissions-policy");
        String aVal = after.firstHeader("permissions-policy");
        int bScore = bVal.isBlank() ? 0 : 2;
        int aScore = aVal.isBlank() ? 0 : 2;
        return buildComparison(
                "Permissions-Policy",
                hasBaseline,
                summarizeHeader(bVal),
                summarizeHeader(aVal),
                bScore,
                aScore,
                2,
                aScore >= 2 ? "Permissions-Policy terkonfigurasi" : "Opsional: batasi fitur browser (camera, microphone, geolocation)"
        );
    }

    private static HeaderComparison compareCors(boolean hasBaseline, ParsedResponse before, ParsedResponse after) {
        String bOrigin = before.firstHeader("access-control-allow-origin");
        String bCreds = before.firstHeader("access-control-allow-credentials");
        String aOrigin = after.firstHeader("access-control-allow-origin");
        String aCreds = after.firstHeader("access-control-allow-credentials");

        int bScore = scoreCors(bOrigin, bCreds);
        int aScore = scoreCors(aOrigin, aCreds);
        String bSum = formatCorsSummary(bOrigin, bCreds);
        String aSum = formatCorsSummary(aOrigin, aCreds);
        String note = switch (aScore) {
            case 0 -> "BERISIKO: Wildcard '*' dengan Allow-Credentials: true";
            case 1 -> "CORS permissive ('*' atau 'null') — pastikan hanya untuk data publik";
            default -> "Tidak ada konfigurasi CORS wildcard berisiko";
        };
        return buildComparison("Access-Control-Allow-Origin (CORS)", hasBaseline, bSum, aSum, bScore, aScore, 2, note);
    }

    private static int scoreCors(String origin, String creds) {
        String o = origin.trim();
        boolean allowCreds = "true".equalsIgnoreCase(creds.trim());
        if ("*".equals(o) && allowCreds) {
            return 0;
        }
        if ("*".equals(o) || "null".equalsIgnoreCase(o)) {
            return 1;
        }
        return 2;
    }

    private static String formatCorsSummary(String origin, String creds) {
        if (origin.isBlank() && creds.isBlank()) {
            return "(not set)";
        }
        return "ACAO=" + (origin.isBlank() ? "-" : sanitizeHeaderVal(origin))
                + (creds.isBlank() ? "" : "; ACAC=" + sanitizeHeaderVal(creds));
    }

    private static HeaderComparison compareBannerDisclosure(boolean hasBaseline, ParsedResponse before, ParsedResponse after) {
        String bBanner = formatBanner(before.firstHeader("server"), before.firstHeader("x-powered-by"));
        String aBanner = formatBanner(after.firstHeader("server"), after.firstHeader("x-powered-by"));
        int bScore = scoreBanner(before.firstHeader("server"), before.firstHeader("x-powered-by"));
        int aScore = scoreBanner(after.firstHeader("server"), after.firstHeader("x-powered-by"));
        String note = aScore >= 2
                ? "Tidak ada banner versi server/framework yang terekspos"
                : "Sembunyikan versi di header Server / hapus X-Powered-By";
        return buildComparison("Server / X-Powered-By (Banner Disclosure)", hasBaseline, bBanner, aBanner, bScore, aScore, 2, note);
    }

    private static String formatBanner(String server, String poweredBy) {
        List<String> parts = new ArrayList<>();
        if (!server.isBlank()) {
            parts.add("Server: " + sanitizeHeaderVal(server));
        }
        if (!poweredBy.isBlank()) {
            parts.add("X-Powered-By: " + sanitizeHeaderVal(poweredBy));
        }
        return parts.isEmpty() ? "(none disclosed)" : String.join(" | ", parts);
    }

    private static int scoreBanner(String server, String poweredBy) {
        boolean hasPoweredBy = !poweredBy.isBlank();
        boolean serverHasVersion = !server.isBlank() && server.matches(".*\\d+\\.\\d+.*");
        if (hasPoweredBy || serverHasVersion) {
            return 1;
        }
        return 2;
    }

    private static HeaderComparison compareSetCookies(boolean hasBaseline, ParsedResponse before, ParsedResponse after) {
        List<String> bCookies = before.allHeaders("set-cookie");
        List<String> aCookies = after.allHeaders("set-cookie");

        if (bCookies.isEmpty() && aCookies.isEmpty()) {
            return new HeaderComparison(
                    "Set-Cookie Flags (Secure / HttpOnly / SameSite)",
                    hasBaseline ? "(no Set-Cookie)" : "(no baseline)",
                    "(no Set-Cookie)",
                    ChangeState.UNCHANGED_INFO,
                    "Response tidak menerbitkan cookie baru"
            );
        }
        if (!bCookies.isEmpty() && aCookies.isEmpty()) {
            return new HeaderComparison(
                    "Set-Cookie Flags (Secure / HttpOnly / SameSite)",
                    summarizeCookies(bCookies),
                    "(no Set-Cookie issued)",
                    ChangeState.UNCHANGED_INFO,
                    "Response terbaru tidak menerbitkan Set-Cookie (uncheck auth header jika ingin memverifikasi penerbitan cookie baru)"
            );
        }

        int aScore = scoreCookies(aCookies);
        String aSum = summarizeCookies(aCookies);
        String note = aScore >= 3
                ? "Seluruh Set-Cookie memiliki flag Secure, HttpOnly, dan SameSite"
                : "Pastikan cookie sesi memakai Secure; HttpOnly; SameSite=Lax/Strict";
        if (bCookies.isEmpty()) {
            ChangeState st = aScore >= 3 ? ChangeState.UNCHANGED_SECURE : ChangeState.UNCHANGED_WEAK;
            return new HeaderComparison(
                    "Set-Cookie Flags (Secure / HttpOnly / SameSite)",
                    hasBaseline ? "(no Set-Cookie)" : "(no baseline)",
                    aSum,
                    st,
                    note
            );
        }

        int bScore = scoreCookies(bCookies);
        String bSum = summarizeCookies(bCookies);
        return buildComparison(
                "Set-Cookie Flags (Secure / HttpOnly / SameSite)",
                hasBaseline,
                bSum,
                aSum,
                bScore,
                aScore,
                3,
                note
        );
    }

    private static int scoreCookies(List<String> setCookieHeaders) {
        if (setCookieHeaders.isEmpty()) {
            return 3;
        }
        int minScore = 3;
        for (String raw : setCookieHeaders) {
            String[] parts = raw.split(";");
            boolean secure = false;
            boolean httpOnly = false;
            boolean sameSite = false;
            for (int i = 1; i < parts.length; i++) {
                String attr = parts[i].trim().toLowerCase(Locale.ROOT);
                if ("secure".equals(attr)) {
                    secure = true;
                } else if ("httponly".equals(attr)) {
                    httpOnly = true;
                } else if (attr.equals("samesite=strict") || attr.equals("samesite=lax") || attr.equals("samesite=none")) {
                    sameSite = true;
                }
            }
            int score = (secure ? 1 : 0) + (httpOnly ? 1 : 0) + (sameSite ? 1 : 0);
            minScore = Math.min(minScore, score);
        }
        return minScore;
    }

    /**
     * Summarizes Set-Cookie headers strictly into cookie name + security flags.
     * Raw cookie values are NEVER included.
     */
    private static String summarizeCookies(List<String> setCookieHeaders) {
        if (setCookieHeaders.isEmpty()) {
            return "(no Set-Cookie)";
        }
        List<String> summaries = new ArrayList<>();
        for (String raw : setCookieHeaders) {
            String[] parts = raw.split(";");
            String first = parts.length > 0 ? parts[0].trim() : "";
            int eq = first.indexOf('=');
            String name = eq > 0 ? first.substring(0, eq).trim() : "cookie";

            boolean secure = false;
            boolean httpOnly = false;
            String sameSite = "MISSING";
            for (int i = 1; i < parts.length; i++) {
                String attr = parts[i].trim();
                String lower = attr.toLowerCase(Locale.ROOT);
                if ("secure".equals(lower)) {
                    secure = true;
                } else if ("httponly".equals(lower)) {
                    httpOnly = true;
                } else if (lower.startsWith("samesite=")) {
                    sameSite = attr.substring("samesite=".length()).trim();
                }
            }
            summaries.add(String.format(
                    "%s [Secure=%s, HttpOnly=%s, SameSite=%s]",
                    name, secure ? "YES" : "NO", httpOnly ? "YES" : "NO", sameSite
            ));
        }
        return String.join(" | ", summaries);
    }

    private static HeaderComparison buildComparison(
            String name,
            boolean hasBaseline,
            String beforeSummary,
            String afterSummary,
            int beforeScore,
            int afterScore,
            int secureThreshold,
            String note
    ) {
        if (!hasBaseline) {
            ChangeState state = afterScore >= secureThreshold ? ChangeState.UNCHANGED_SECURE : ChangeState.UNCHANGED_WEAK;
            return new HeaderComparison(name, "(no baseline)", afterSummary, state, note);
        }
        ChangeState state;
        if (afterScore > beforeScore) {
            state = ChangeState.IMPROVED;
        } else if (afterScore < beforeScore) {
            state = ChangeState.REGRESSED;
        } else {
            state = afterScore >= secureThreshold ? ChangeState.UNCHANGED_SECURE : ChangeState.UNCHANGED_WEAK;
        }
        return new HeaderComparison(name, beforeSummary, afterSummary, state, note);
    }

    private static String summarizeHeader(String val) {
        if (val == null || val.isBlank()) {
            return "(missing)";
        }
        return sanitizeHeaderVal(val);
    }

    private static String sanitizeHeaderVal(String val) {
        String clean = Sanitizer.sanitizeHttpText(val.trim());
        return clean.length() > 140 ? clean.substring(0, 140) + "..." : clean;
    }

    private static ParsedResponse parseResponse(String rawResponse) {
        Map<String, List<String>> headers = new LinkedHashMap<>();
        int statusCode = -1;
        if (rawResponse == null || rawResponse.isBlank()) {
            return new ParsedResponse(statusCode, headers);
        }

        String headerBlock = rawResponse;
        int crlfBreak = rawResponse.indexOf("\r\n\r\n");
        int lfBreak = rawResponse.indexOf("\n\n");
        int split = -1;
        if (crlfBreak >= 0 && lfBreak >= 0) {
            split = Math.min(crlfBreak, lfBreak);
        } else if (crlfBreak >= 0) {
            split = crlfBreak;
        } else if (lfBreak >= 0) {
            split = lfBreak;
        }
        if (split >= 0) {
            headerBlock = rawResponse.substring(0, split);
        }

        String[] lines = headerBlock.split("\\r?\\n");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (line.isEmpty()) {
                continue;
            }
            if (i == 0) {
                Matcher m = STATUS_LINE_RE.matcher(line);
                if (m.matches()) {
                    try {
                        statusCode = Integer.parseInt(m.group(1));
                    } catch (NumberFormatException ignored) {
                    }
                    continue;
                }
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String key = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();
            headers.computeIfAbsent(key, k -> new ArrayList<>()).add(value);
        }
        return new ParsedResponse(statusCode, headers);
    }
}
