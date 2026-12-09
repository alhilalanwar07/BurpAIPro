package burp.core;

import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Local 0ms Session & Authentication Diagnostics Engine mapped to OWASP ASVS V2/V3
 * (Feature #13 — BurpAI Pro v2.1.1).
 *
 * <p>Passively detects 401/403 challenges, login redirects, cookie expiry invalidations,
 * and weak session cookie attributes directly on HTTP responses without calling external AI
 * or sending outbound traffic. Provides explicit OWASP ASVS v4.0.3 V2/V3 control IDs plus
 * actionable Burp Suite Session Handling Rules & Macro guidance.</p>
 */
public final class SessionAuthDetector {
    public static final int DEFAULT_MAX_DEDUP_KEYS = 1_000;
    public static final long DEFAULT_COOLDOWN_MS = 5L * 60L * 1000L; // 5 minutes per host+signal+path

    private static final Pattern LOGIN_LOCATION_RE = Pattern.compile(
            "(?i)(?:^|/)(?:sign[-_]?in|log[-_]?in|auth(?:enticate)?|sso|oauth2?|saml|cas|reauth|session[-_]?expired)(?:[/?#&]|$)"
    );
    private static final Pattern SESSION_COOKIE_NAME_RE = Pattern.compile(
            "(?i)(?:sess(?:ion)?|sid|jsessionid|phpsessid|asp\\.net_sessionid|connect\\.sid|laravel_session|auth|token|jwt|access|refresh|remember|identity|csrf|xsrf)"
    );
    private static final Pattern CSRF_COOKIE_NAME_RE = Pattern.compile("(?i)(?:csrf|xsrf)");
    private static final Pattern WWW_AUTH_SCHEME_RE = Pattern.compile("^\\s*([A-Za-z0-9_-]+)");
    private static final Pattern WWW_AUTH_ERROR_RE = Pattern.compile("(?i)error\\s*=\\s*\"?([a-zA-Z0-9_.-]{1,48})\"?");

    public enum SignalType {
        HTTP_401_UNAUTHORIZED("401 Unauthorized / Auth Challenge"),
        HTTP_403_FORBIDDEN("403 Forbidden / Access or CSRF Denial"),
        REDIRECT_TO_LOGIN("Redirect to Login / Session Expired"),
        SESSION_COOKIE_EXPIRED("Session Cookie Invalidated / Expired"),
        WEAK_SESSION_COOKIE_FLAGS("Weak Session Cookie Security Flags");

        private final String displayName;

        SignalType(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    public record AuthDiagnostic(
            SignalType type,
            String risk,
            int confidence,
            List<String> asvsControls,
            String title,
            String evidence,
            String burpSessionGuidance,
            String serverRemediation,
            String host,
            String method,
            String url,
            String normalizedPath
    ) {
        public String asvsSummary() {
            return String.join(", ", asvsControls);
        }

        public String dedupKey() {
            return (host == null ? "" : host.toLowerCase(Locale.ROOT))
                    + "|" + type.name()
                    + "|" + (normalizedPath == null ? "/" : normalizedPath);
        }
    }

    private final int maxDedupKeys;
    private final long cooldownMillis;
    private final Clock clock;
    private final Map<String, Long> recentAlerts;

    public SessionAuthDetector() {
        this(DEFAULT_MAX_DEDUP_KEYS, DEFAULT_COOLDOWN_MS, Clock.systemUTC());
    }

    public SessionAuthDetector(int maxDedupKeys, long cooldownMillis, Clock clock) {
        this.maxDedupKeys = Math.max(32, maxDedupKeys);
        this.cooldownMillis = Math.max(0L, cooldownMillis);
        this.clock = clock == null ? Clock.systemUTC() : clock;
        int initCap = Math.min(256, this.maxDedupKeys);
        this.recentAlerts = new LinkedHashMap<>(initCap, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Long> eldest) {
                return size() > SessionAuthDetector.this.maxDedupKeys;
            }
        };
    }

    /**
     * Suppresses duplicate session/auth alerts for the same (host, signal, normalizedPath)
     * within the configured cooldown window.
     */
    public boolean shouldRecord(AuthDiagnostic diagnostic) {
        if (diagnostic == null) {
            return false;
        }
        String key = diagnostic.dedupKey();
        long now = clock.millis();
        synchronized (recentAlerts) {
            Long last = recentAlerts.get(key);
            if (last != null && (now - last) < cooldownMillis) {
                return false;
            }
            recentAlerts.put(key, now);
            return true;
        }
    }

    public void clear() {
        synchronized (recentAlerts) {
            recentAlerts.clear();
        }
    }

    public int trackedAlertCount() {
        synchronized (recentAlerts) {
            return recentAlerts.size();
        }
    }

    /**
     * Pure 0ms passive inspection of an HTTP response for auth/session diagnostics mapped to OWASP ASVS V2/V3.
     */
    public static List<AuthDiagnostic> inspectRawResponse(
            String host,
            String method,
            String rawUrl,
            int statusCode,
            String rawResponse
    ) {
        if (rawResponse == null || rawResponse.isBlank()) {
            return List.of();
        }

        String normHost = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
        String normMethod = (method == null || method.isBlank()) ? "GET" : method.trim().toUpperCase(Locale.ROOT);
        String url = rawUrl == null ? "" : rawUrl.trim();
        String normPath = extractNormalizedPath(url);

        Map<String, List<String>> headers = parseHeaders(rawResponse);
        String bodyExcerpt = extractBodyExcerpt(rawResponse, 2048);

        List<AuthDiagnostic> findings = new ArrayList<>();

        // 1. HTTP 401 Unauthorized
        if (statusCode == 401) {
            findings.add(build401Diagnostic(normHost, normMethod, url, normPath, headers));
        }

        // 2. HTTP 403 Forbidden
        if (statusCode == 403) {
            findings.add(build403Diagnostic(normHost, normMethod, url, normPath, bodyExcerpt));
        }

        // 3. HTTP 3xx Redirect to Login / Session Expired
        if (statusCode == 301 || statusCode == 302 || statusCode == 303 || statusCode == 307 || statusCode == 308) {
            String location = firstHeader(headers, "location");
            if (!location.isBlank() && LOGIN_LOCATION_RE.matcher(location).find()) {
                findings.add(buildLoginRedirectDiagnostic(normHost, normMethod, url, normPath, statusCode, location));
            }
        }

        // 4 & 5. Set-Cookie inspection (expired session invalidation vs weak cookie attributes)
        List<String> setCookies = headers.getOrDefault("set-cookie", List.of());
        if (!setCookies.isEmpty()) {
            inspectSetCookies(normHost, normMethod, url, normPath, setCookies, findings);
        }

        return List.copyOf(findings);
    }

    public static String formatDetailedReport(String targetLabel, List<AuthDiagnostic> diagnostics) {
        StringBuilder sb = new StringBuilder(1024);
        sb.append("=== BURPAI PRO — SESSION & AUTH DIAGNOSTICS (OWASP ASVS V2/V3 — LOCAL 0ms) ===\n");
        sb.append("Target: ").append(targetLabel == null ? "-" : targetLabel).append("\n\n");

        if (diagnostics == null || diagnostics.isEmpty()) {
            sb.append("Tidak ditemukan indikasi session expiry, auth challenge (401/403/login redirect), ")
                    .append("atau atribut Set-Cookie sesi yang lemah pada response ini.\n");
            return sb.toString();
        }

        sb.append("Ditemukan ").append(diagnostics.size()).append(" observasi session/autentikasi:\n\n");
        int idx = 1;
        for (AuthDiagnostic d : diagnostics) {
            sb.append(String.format("%d. [%s | Conf: %d%%] %s%n", idx++, d.risk(), d.confidence(), d.title()));
            sb.append("   ASVS Controls : ").append(d.asvsSummary()).append('\n');
            sb.append("   Evidence      : ").append(d.evidence()).append('\n');
            sb.append("   Burp Session  : ").append(d.burpSessionGuidance()).append('\n');
            sb.append("   Remediation   : ").append(d.serverRemediation()).append("\n\n");
        }
        return sb.toString();
    }

    private static AuthDiagnostic build401Diagnostic(
            String host, String method, String url, String normPath, Map<String, List<String>> headers
    ) {
        String wwwAuth = firstHeader(headers, "www-authenticate");
        String scheme = "Unknown";
        String errorCode = "";
        if (!wwwAuth.isBlank()) {
            Matcher sm = WWW_AUTH_SCHEME_RE.matcher(wwwAuth);
            if (sm.find()) {
                scheme = sm.group(1);
            }
            Matcher em = WWW_AUTH_ERROR_RE.matcher(wwwAuth);
            if (em.find()) {
                errorCode = em.group(1);
            }
        }

        boolean cleartextBasic = "Basic".equalsIgnoreCase(scheme)
                && url.toLowerCase(Locale.ROOT).startsWith("http://");

        String risk = cleartextBasic ? "High" : "Info";
        List<String> asvs = cleartextBasic
                ? List.of("ASVS V2.1.1", "ASVS V2.2.1", "ASVS V9.1.1")
                : List.of("ASVS V2.2.1", "ASVS V3.3.2", "ASVS V3.5.3");

        String title = cleartextBasic
                ? "HTTP 401 Basic Authentication Challenge over Cleartext HTTP (ASVS V2.1.1 / V9.1.1)"
                : "HTTP 401 Unauthorized — Session/Token Expired or Missing (" + scheme + ")";

        String evidence = "HTTP 401 on " + method + " " + normPath
                + (wwwAuth.isBlank() ? " (tanpa header WWW-Authenticate)"
                : " | WWW-Authenticate scheme=" + scheme + (errorCode.isEmpty() ? "" : ", error=" + errorCode));

        String burpGuidance = "Bearer".equalsIgnoreCase(scheme)
                ? "Buka Settings > Sessions > Session Handling Rules: tambahkan Rule dengan aksi 'Run a macro' (request refresh/login token) "
                + "atau gunakan plugin token-refresh untuk menyuntikkan header Authorization: Bearer terbaru secara otomatis ke Repeater/Scanner."
                : "Buka Settings > Sessions > Session Handling Rules: aktifkan 'Use cookies from Burp's cookie jar' + "
                + "'Check session is valid' (cocokkan status 401) lalu arahkan ke Login Macro untuk re-login otomatis.";

        String remediation = cleartextBasic
                ? "WAJIB enforce HTTPS/TLS (redirect 301 + HSTS) untuk seluruh endpoint autentikasi; hindari Basic Auth tanpa TLS."
                : "Pastikan endpoint 401 mengembalikan header WWW-Authenticate standar (RFC 9110), token expiry singkat (ASVS V3.3.2), "
                + "dan tidak membocorkan detail stacktrace/user-enumeration pada pesan error.";

        return new AuthDiagnostic(
                SignalType.HTTP_401_UNAUTHORIZED,
                risk,
                cleartextBasic ? 95 : 90,
                asvs,
                title,
                evidence,
                burpGuidance,
                remediation,
                host,
                method,
                url,
                normPath
        );
    }

    private static AuthDiagnostic build403Diagnostic(
            String host, String method, String url, String normPath, String bodyExcerpt
    ) {
        String lowerBody = bodyExcerpt.toLowerCase(Locale.ROOT);
        boolean looksCsrf = lowerBody.contains("csrf") || lowerBody.contains("xsrf") || lowerBody.contains("invalid token");

        List<String> asvs = looksCsrf
                ? List.of("ASVS V4.2.2", "ASVS V3.2.1")
                : List.of("ASVS V4.1.3", "ASVS V2.2.1");

        String title = looksCsrf
                ? "HTTP 403 Forbidden — Indikasi Anti-CSRF Token Invalid/Expired (ASVS V4.2.2)"
                : "HTTP 403 Forbidden — Akses Ditolak / Role Insufficient (ASVS V4.1.3)";

        String evidence = "HTTP 403 on " + method + " " + normPath
                + (looksCsrf ? " (response body mengindikasikan validasi CSRF/XSRF token gagal)" : " (access denied)");

        String burpGuidance = looksCsrf
                ? "Buat Burp Macro di Settings > Sessions > Macros yang memanggil halaman/endpoint sumber CSRF token, "
                + "lalu di Session Handling Rule pilih 'Run a macro' dan map parameter/header CSRF otomatis pada request target."
                : "Verifikasi apakah akun uji di Burp Cookie Jar / Authorization header memiliki role yang sesuai "
                + "atau sesi sedang dibatasi oleh WAF/RBAC.";

        String remediation = looksCsrf
                ? "Pertahankan proteksi Anti-CSRF synchronizer token / SameSite strict pada seluruh operasi state-changing (ASVS V4.2.2)."
                : "Pastikan otorisasi RBAC/ABAC ditegakkan konsisten di sisi server untuk setiap endpoint (deny-by-default, ASVS V4.1.3).";

        return new AuthDiagnostic(
                SignalType.HTTP_403_FORBIDDEN,
                "Info",
                85,
                asvs,
                title,
                evidence,
                burpGuidance,
                remediation,
                host,
                method,
                url,
                normPath
        );
    }

    private static AuthDiagnostic buildLoginRedirectDiagnostic(
            String host, String method, String url, String normPath, int statusCode, String location
    ) {
        String safeLocation = Sanitizer.sanitizeHttpText(location.trim());
        if (safeLocation.length() > 140) {
            safeLocation = safeLocation.substring(0, 140) + "...";
        }

        return new AuthDiagnostic(
                SignalType.REDIRECT_TO_LOGIN,
                "Info",
                92,
                List.of("ASVS V3.3.1", "ASVS V3.3.2"),
                "Session Expired — HTTP " + statusCode + " Redirect ke Halaman Login",
                "HTTP " + statusCode + " on " + method + " " + normPath + " -> Location: " + safeLocation,
                "Di Burp Settings > Sessions > Session Handling Rules, tambahkan rule 'Check session is valid' dengan "
                        + "kondisi 'Response headers contain: Location:' mengarah ke login, lalu pilih 'If session is invalid, perform: Run a macro' (Login Macro).",
                "Pastikan validasi redirect target ('next'/'returnUrl') hanya mengizinkan path relatif/whitelist (mencegah Open Redirect) "
                        + "serta invalidate session ID lama saat re-login (ASVS V3.2.1).",
                host,
                method,
                url,
                normPath
        );
    }

    private static void inspectSetCookies(
            String host,
            String method,
            String url,
            String normPath,
            List<String> setCookies,
            List<AuthDiagnostic> out
    ) {
        List<String> expiredCookieNames = new ArrayList<>();
        List<String> weakSummaries = new ArrayList<>();
        List<String> missingAsvs = new ArrayList<>();
        boolean missingSecureOrHttpOnly = false;

        for (String rawCookie : setCookies) {
            String[] parts = rawCookie.split(";");
            if (parts.length == 0) {
                continue;
            }
            String first = parts[0].trim();
            int eq = first.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String name = first.substring(0, eq).trim();
            String value = first.substring(eq + 1).trim();

            if (!SESSION_COOKIE_NAME_RE.matcher(name).find()) {
                continue;
            }

            boolean isExpired = value.isEmpty() || "deleted".equalsIgnoreCase(value);
            boolean hasSecure = false;
            boolean hasHttpOnly = false;
            String sameSite = "MISSING";

            for (int i = 1; i < parts.length; i++) {
                String attr = parts[i].trim();
                String lower = attr.toLowerCase(Locale.ROOT);
                if ("secure".equals(lower)) {
                    hasSecure = true;
                } else if ("httponly".equals(lower)) {
                    hasHttpOnly = true;
                } else if (lower.startsWith("samesite=")) {
                    sameSite = attr.substring("samesite=".length()).trim();
                } else if (lower.startsWith("max-age=")) {
                    try {
                        long maxAge = Long.parseLong(attr.substring("max-age=".length()).trim());
                        if (maxAge <= 0) {
                            isExpired = true;
                        }
                    } catch (NumberFormatException ignored) {
                    }
                } else if (lower.startsWith("expires=") && (lower.contains("1970") || lower.contains("1969"))) {
                    isExpired = true;
                }
            }

            if (isExpired) {
                expiredCookieNames.add(name);
                continue;
            }

            boolean isCsrfCookie = CSRF_COOKIE_NAME_RE.matcher(name).find();
            boolean needHttpOnly = !isCsrfCookie && !hasHttpOnly;
            boolean needSecure = !hasSecure;
            boolean needSameSite = "MISSING".equals(sameSite);

            if (needSecure || needHttpOnly || needSameSite) {
                if (needSecure || needHttpOnly) {
                    missingSecureOrHttpOnly = true;
                }
                if (needSecure && !missingAsvs.contains("ASVS V3.4.1")) {
                    missingAsvs.add("ASVS V3.4.1");
                }
                if (needHttpOnly && !missingAsvs.contains("ASVS V3.4.2")) {
                    missingAsvs.add("ASVS V3.4.2");
                }
                if (needSameSite && !missingAsvs.contains("ASVS V3.4.3")) {
                    missingAsvs.add("ASVS V3.4.3");
                }
                weakSummaries.add(String.format(
                        "%s [Secure=%s, HttpOnly=%s, SameSite=%s]",
                        name, hasSecure ? "YES" : "NO", hasHttpOnly ? "YES" : "NO", sameSite
                ));
            }
        }

        if (!expiredCookieNames.isEmpty()) {
            out.add(new AuthDiagnostic(
                    SignalType.SESSION_COOKIE_EXPIRED,
                    "Info",
                    90,
                    List.of("ASVS V3.3.1", "ASVS V3.3.2"),
                    "Session Cookie Di-Expire oleh Server (" + String.join(", ", expiredCookieNames) + ")",
                    "Server mengirim Set-Cookie invalidasi (Max-Age<=0 / Expires 1970 / empty value) untuk: "
                            + String.join(", ", expiredCookieNames),
                    "Sesi pada Burp Cookie Jar kemungkinan baru saja logout/invalid. Jalankan ulang Login Macro atau login ulang lewat Proxy Browser sebelum melanjutkan pengujian terautentikasi.",
                    "Pastikan logout tidak hanya menghapus cookie di browser tetapi juga mencabut session token di backend/session store (ASVS V3.3.1).",
                    host,
                    method,
                    url,
                    normPath
            ));
        }

        if (!weakSummaries.isEmpty()) {
            out.add(new AuthDiagnostic(
                    SignalType.WEAK_SESSION_COOKIE_FLAGS,
                    missingSecureOrHttpOnly ? "Medium" : "Low",
                    92,
                    List.copyOf(missingAsvs),
                    "Session Cookie Tanpa Atribut Keamanan Lengkap (" + String.join(", ", missingAsvs) + ")",
                    "Set-Cookie sesi lemah pada " + method + " " + normPath + ": " + String.join(" | ", weakSummaries),
                    "Catat cookie ini dalam laporan audit konfigurasi sesi; gunakan Re-Check Fix di tab History setelah developer menambahkan flag Secure/HttpOnly/SameSite.",
                    "Tambahkan atribut Secure (ASVS V3.4.1), HttpOnly untuk cookie sesi non-CSRF (ASVS V3.4.2), dan SameSite=Lax/Strict (ASVS V3.4.3); "
                            + "pertimbangkan prefix __Host- (ASVS V3.4.4).",
                    host,
                    method,
                    url,
                    normPath
            ));
        }
    }

    private static Map<String, List<String>> parseHeaders(String rawResponse) {
        Map<String, List<String>> map = new LinkedHashMap<>();
        String headerBlock = rawResponse;
        int crlf = rawResponse.indexOf("\r\n\r\n");
        int lf = rawResponse.indexOf("\n\n");
        int split = (crlf >= 0 && lf >= 0) ? Math.min(crlf, lf) : Math.max(crlf, lf);
        if (split >= 0) {
            headerBlock = rawResponse.substring(0, split);
        }
        String[] lines = headerBlock.split("\\r?\\n");
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String key = lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String val = lines[i].substring(colon + 1).trim();
            map.computeIfAbsent(key, k -> new ArrayList<>()).add(val);
        }
        return map;
    }

    private static String firstHeader(Map<String, List<String>> headers, String lowerName) {
        List<String> vals = headers.get(lowerName);
        return (vals == null || vals.isEmpty()) ? "" : vals.get(0);
    }

    private static String extractBodyExcerpt(String rawResponse, int maxChars) {
        int crlf = rawResponse.indexOf("\r\n\r\n");
        int bodyStart = crlf >= 0 ? crlf + 4 : -1;
        if (bodyStart < 0) {
            int lf = rawResponse.indexOf("\n\n");
            bodyStart = lf >= 0 ? lf + 2 : -1;
        }
        if (bodyStart < 0 || bodyStart >= rawResponse.length()) {
            return "";
        }
        int end = Math.min(rawResponse.length(), bodyStart + maxChars);
        return rawResponse.substring(bodyStart, end);
    }

    private static String extractNormalizedPath(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "/";
        }
        String trimmed = rawUrl.trim();
        int q = trimmed.indexOf('?');
        String noQuery = q >= 0 ? trimmed.substring(0, q) : trimmed;
        int schemeIdx = noQuery.indexOf("://");
        if (schemeIdx > 0) {
            int slash = noQuery.indexOf('/', schemeIdx + 3);
            return RequestFingerprinter.normalizePath(slash >= 0 ? noQuery.substring(slash) : "/");
        }
        return RequestFingerprinter.normalizePath(noQuery);
    }
}
