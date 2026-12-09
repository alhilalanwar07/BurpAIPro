package burp.core;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * SessionContextTracker (Feature #6 — BurpAI Pro v2.1.1):
 * Keeps a bounded per-host sliding window of the last 2 HTTP request/response turns
 * so the AI understands login, CSRF, and multi-step session flows.
 *
 * Hardening guarantees:
 * - Bounded memory: max 100 hosts * 2 turns * 8 KB (4 KB req + 4 KB resp) <= ~1.6 MB worst-case.
 * - Mandatory secret masking via Sanitizer.
 * - Set-Cookie headers are summarized into attribute flags only (HttpOnly, Secure, SameSite, Max-Age, Path)
 *   without ever storing or transmitting raw session cookie values.
 */
public final class SessionContextTracker {
    public static final int DEFAULT_WINDOW_SIZE = 2;
    public static final int DEFAULT_MAX_HOSTS = 100;
    public static final int MAX_REQUEST_SNIPPET_CHARS = 4_096;
    public static final int MAX_RESPONSE_SNIPPET_CHARS = 4_096;

    private static final Pattern SET_COOKIE_LINE_RE = Pattern.compile("(?im)^set-cookie\\s*:\\s*([^\\r\\n]+)");

    public record ContextTurn(
            long timestampMillis,
            String method,
            String url,
            int statusCode,
            String requestSummary,
            String responseSummary,
            List<String> setCookieFlags
    ) {
    }

    private final int windowSize;
    private final int maxHosts;
    private final Object lock = new Object();
    private final LinkedHashMap<String, Deque<ContextTurn>> hostWindows;

    public SessionContextTracker() {
        this(DEFAULT_WINDOW_SIZE, DEFAULT_MAX_HOSTS);
    }

    public SessionContextTracker(int windowSize, int maxHosts) {
        if (windowSize < 1) {
            throw new IllegalArgumentException("windowSize harus >= 1");
        }
        if (maxHosts < 1) {
            throw new IllegalArgumentException("maxHosts harus >= 1");
        }
        this.windowSize = windowSize;
        this.maxHosts = maxHosts;
        this.hostWindows = new LinkedHashMap<>(32, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Deque<ContextTurn>> eldest) {
                return size() > SessionContextTracker.this.maxHosts;
            }
        };
    }

    /**
     * Records one completed HTTP request/response turn for the given host.
     */
    public void recordTurn(
            String host,
            String method,
            String url,
            int statusCode,
            String rawRequest,
            String rawResponse
    ) {
        if (host == null || host.isBlank()) {
            return;
        }
        String normHost = host.trim().toLowerCase(Locale.ROOT);
        String safeRawResp = rawResponse == null ? "" : rawResponse;
        List<String> cookieFlags = summarizeSetCookieHeaders(safeRawResp);

        String reqClean = cap(Sanitizer.sanitizeHttpText(rawRequest == null ? "" : rawRequest), MAX_REQUEST_SNIPPET_CHARS);
        // Sanitasi seluruh header/body dulu, lalu sisipkan ringkasan flag Set-Cookie (tanpa nilai mentah)
        String respSanitized = Sanitizer.sanitizeHttpText(safeRawResp);
        String respWithFlags = restoreSummarizedSetCookies(respSanitized, cookieFlags);
        String respClean = cap(respWithFlags, MAX_RESPONSE_SNIPPET_CHARS);

        ContextTurn turn = new ContextTurn(
                System.currentTimeMillis(),
                (method == null || method.isBlank()) ? "GET" : method.trim().toUpperCase(Locale.ROOT),
                url == null ? "" : url.trim(),
                statusCode,
                reqClean,
                respClean,
                List.copyOf(cookieFlags)
        );

        synchronized (lock) {
            Deque<ContextTurn> deque = hostWindows.computeIfAbsent(normHost, k -> new ArrayDeque<>(windowSize + 1));
            deque.addLast(turn);
            while (deque.size() > windowSize) {
                deque.removeFirst();
            }
        }
    }

    /**
     * Returns up to the last 2 turns for the given host in chronological order (oldest -> newest).
     */
    public List<ContextTurn> getRecentTurns(String host) {
        if (host == null || host.isBlank()) {
            return List.of();
        }
        String normHost = host.trim().toLowerCase(Locale.ROOT);
        synchronized (lock) {
            Deque<ContextTurn> deque = hostWindows.get(normHost);
            if (deque == null || deque.isEmpty()) {
                return List.of();
            }
            return List.copyOf(deque);
        }
    }

    public int trackedHostCount() {
        synchronized (lock) {
            return hostWindows.size();
        }
    }

    public void clear() {
        synchronized (lock) {
            hostWindows.clear();
        }
    }

    /**
     * Extracts all Set-Cookie headers from a raw HTTP response and summarizes each into
     * cookie name + security flags ONLY (never exposing the raw value).
     */
    public static List<String> summarizeSetCookieHeaders(String rawResponse) {
        if (rawResponse == null || rawResponse.isEmpty()) {
            return List.of();
        }
        String headerPart = extractHeaderSection(rawResponse);
        List<String> summaries = new ArrayList<>();
        Matcher m = SET_COOKIE_LINE_RE.matcher(headerPart);
        while (m.find()) {
            summaries.add(summarizeSingleSetCookie(m.group(1)));
        }
        return summaries;
    }

    public static String summarizeSingleSetCookie(String setCookieValue) {
        if (setCookieValue == null || setCookieValue.isBlank()) {
            return "cookie=[EMPTY]";
        }
        String[] parts = setCookieValue.split(";");
        String first = parts[0].trim();
        int eq = first.indexOf('=');
        String cookieName = eq > 0 ? first.substring(0, eq).trim() : first;
        if (cookieName.isEmpty()) {
            cookieName = "unnamed";
        }

        boolean hasHttpOnly = false;
        boolean hasSecure = false;
        String sameSite = null;
        String maxAge = null;
        String path = null;
        boolean expired = false;

        for (int i = 1; i < parts.length; i++) {
            String attr = parts[i].trim();
            if (attr.isEmpty()) {
                continue;
            }
            String lower = attr.toLowerCase(Locale.ROOT);
            if ("httponly".equals(lower)) {
                hasHttpOnly = true;
            } else if ("secure".equals(lower)) {
                hasSecure = true;
            } else if (lower.startsWith("samesite=")) {
                sameSite = attr.substring(attr.indexOf('=') + 1).trim();
            } else if (lower.startsWith("max-age=")) {
                maxAge = attr.substring(attr.indexOf('=') + 1).trim();
                if ("0".equals(maxAge) || maxAge.startsWith("-")) {
                    expired = true;
                }
            } else if (lower.startsWith("path=")) {
                path = attr.substring(attr.indexOf('=') + 1).trim();
            }
        }

        List<String> present = new ArrayList<>();
        if (hasHttpOnly) present.add("HttpOnly");
        if (hasSecure) present.add("Secure");
        if (sameSite != null && !sameSite.isEmpty()) present.add("SameSite=" + sameSite);
        if (maxAge != null && !maxAge.isEmpty()) present.add("Max-Age=" + maxAge + (expired ? " [EXPIRED]" : ""));
        if (path != null && !path.isEmpty()) present.add("Path=" + path);

        List<String> missing = new ArrayList<>();
        if (!hasHttpOnly) missing.add("HttpOnly");
        if (!hasSecure) missing.add("Secure");
        if (sameSite == null || sameSite.isEmpty()) missing.add("SameSite");

        StringBuilder sb = new StringBuilder();
        sb.append(cookieName).append("=[REDACTED] (flags: ")
                .append(present.isEmpty() ? "NONE" : String.join(", ", present));
        if (!missing.isEmpty()) {
            sb.append("; missing: ").append(String.join(", ", missing));
        }
        sb.append(')');
        return sb.toString();
    }

    private static String restoreSummarizedSetCookies(String sanitizedResponse, List<String> cookieFlags) {
        if (sanitizedResponse == null || sanitizedResponse.isEmpty() || cookieFlags.isEmpty()) {
            return sanitizedResponse == null ? "" : sanitizedResponse;
        }
        Matcher m = SET_COOKIE_LINE_RE.matcher(sanitizedResponse);
        StringBuilder sb = new StringBuilder(sanitizedResponse.length() + 64);
        int idx = 0;
        while (m.find()) {
            String replacement = idx < cookieFlags.size()
                    ? "Set-Cookie: " + cookieFlags.get(idx++)
                    : m.group(0);
            m.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String extractHeaderSection(String raw) {
        int crlf = raw.indexOf("\r\n\r\n");
        if (crlf >= 0) {
            return raw.substring(0, crlf);
        }
        int lf = raw.indexOf("\n\n");
        return lf >= 0 ? raw.substring(0, lf) : raw;
    }

    private static String cap(String text, int maxChars) {
        if (text.length() <= maxChars) {
            return text;
        }
        return text.substring(0, maxChars) + "\n[…context capped at " + maxChars + " chars…]";
    }
}
