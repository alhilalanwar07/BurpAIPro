package burp.core;

import burp.model.VulnCatalog;
import burp.report.ReportExporter;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Pure-Java Passive Scanner Deduplicator & Safe Issue Formatter (Feature #10 — BurpAI Pro v2.1.1).
 *
 * <p>Guarantees:</p>
 * <ul>
 *   <li>Consolidation key: {@code ruleId + "|" + normalizedBaseUrl} (numeric/UUID/hex path segments
 *       normalized via {@link RequestFingerprinter#normalizePath(String)}, query/fragment stripped).</li>
 *   <li>Stable issue title format: {@code "BurpAI: " + rule.ruleId()} so Burp Scanner issue
 *       consolidation remains deterministic across runs.</li>
 *   <li>Bounded LRU memory footprint (default max 5,000 keys) — zero unbounded growth.</li>
 *   <li>Strict secret masking + HTML entity escaping for Burp AuditIssue detail/remediation fields.</li>
 * </ul>
 */
public final class PassiveIssueDeduplicator {
    public static final int DEFAULT_MAX_ENTRIES = 5_000;
    public static final String ISSUE_NAME_PREFIX = "BurpAI: ";
    public static final int MAX_COMPACT_REQ_CHARS = 2_800;
    public static final int MAX_COMPACT_RESP_CHARS = 3_000;

    private final int maxEntries;
    private final Map<String, Boolean> seenKeys;
    private final AtomicLong duplicatesSuppressed = new AtomicLong();

    public PassiveIssueDeduplicator() {
        this(DEFAULT_MAX_ENTRIES);
    }

    public PassiveIssueDeduplicator(int maxEntries) {
        this.maxEntries = Math.max(16, maxEntries);
        int cap = Math.min(256, this.maxEntries);
        this.seenKeys = new LinkedHashMap<>(cap, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
                return size() > PassiveIssueDeduplicator.this.maxEntries;
            }
        };
    }

    /**
     * Stable Burp AuditIssue name derived from {@link VulnCatalog}.
     */
    public static String formatIssueName(VulnCatalog rule) {
        VulnCatalog effective = rule == null ? VulnCatalog.GENERIC_PASSIVE_FINDING : rule;
        return ISSUE_NAME_PREFIX + effective.ruleId();
    }

    /**
     * Normalizes a URL into a canonical consolidation base URL:
     * lowercased scheme + host, non-default port preserved, query/fragment stripped,
     * and dynamic path segments normalized ({n}/{u}/{h}).
     */
    public static String normalizeBaseUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "/";
        }
        String trimmed = rawUrl.trim();
        int hashIdx = trimmed.indexOf('#');
        if (hashIdx >= 0) {
            trimmed = trimmed.substring(0, hashIdx);
        }
        int queryIdx = trimmed.indexOf('?');
        String withoutQuery = queryIdx >= 0 ? trimmed.substring(0, queryIdx) : trimmed;

        try {
            URI uri = URI.create(withoutQuery);
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (scheme != null && host != null) {
                String normScheme = scheme.toLowerCase(Locale.ROOT);
                String normHost = host.toLowerCase(Locale.ROOT);
                int port = uri.getPort();
                boolean omitPort = port <= 0
                        || ("http".equals(normScheme) && port == 80)
                        || ("https".equals(normScheme) && port == 443);
                String normPath = RequestFingerprinter.normalizePath(uri.getRawPath());
                return normScheme + "://" + normHost + (omitPort ? "" : ":" + port) + normPath;
            }
        } catch (IllegalArgumentException ignored) {
            // Fall through to path-level normalization
        }

        // Fallback for malformed or relative URLs (e.g., spaces or unencoded brackets)
        int schemeIdx = withoutQuery.indexOf("://");
        if (schemeIdx > 0) {
            String scheme = withoutQuery.substring(0, schemeIdx).toLowerCase(Locale.ROOT);
            String rest = withoutQuery.substring(schemeIdx + 3);
            int slashIdx = rest.indexOf('/');
            String authority = (slashIdx >= 0 ? rest.substring(0, slashIdx) : rest).toLowerCase(Locale.ROOT);
            String pathPart = slashIdx >= 0 ? rest.substring(slashIdx) : "/";
            if (("http".equals(scheme) && authority.endsWith(":80"))) {
                authority = authority.substring(0, authority.length() - 3);
            } else if (("https".equals(scheme) && authority.endsWith(":443"))) {
                authority = authority.substring(0, authority.length() - 4);
            }
            return scheme + "://" + authority + RequestFingerprinter.normalizePath(pathPart);
        }
        return RequestFingerprinter.normalizePath(withoutQuery);
    }

    /**
     * Builds deterministic consolidation key: {@code ruleId + "|" + normalizedBaseUrl}.
     */
    public static String buildKey(String ruleId, String rawUrl) {
        String normRule = (ruleId == null || ruleId.isBlank())
                ? VulnCatalog.GENERIC_PASSIVE_FINDING.ruleId()
                : ruleId.trim().toUpperCase(Locale.ROOT);
        return normRule + "|" + normalizeBaseUrl(rawUrl);
    }

    /**
     * Atomically records a (ruleId, url) pair if not seen yet.
     *
     * @return {@code true} if this is a brand-new finding (should be reported),
     *         {@code false} if a duplicate was already reported.
     */
    public boolean markIfNew(String ruleId, String rawUrl) {
        String key = buildKey(ruleId, rawUrl);
        synchronized (seenKeys) {
            if (seenKeys.containsKey(key)) {
                duplicatesSuppressed.incrementAndGet();
                return false;
            }
            seenKeys.put(key, Boolean.TRUE);
            return true;
        }
    }

    public boolean contains(String ruleId, String rawUrl) {
        String key = buildKey(ruleId, rawUrl);
        synchronized (seenKeys) {
            return seenKeys.containsKey(key);
        }
    }

    public void clear() {
        synchronized (seenKeys) {
            seenKeys.clear();
        }
        duplicatesSuppressed.set(0);
    }

    public int size() {
        synchronized (seenKeys) {
            return seenKeys.size();
        }
    }

    public long duplicatesSuppressed() {
        return duplicatesSuppressed.get();
    }

    /**
     * Canonical consolidation predicate used by {@code PassiveScanCheck.consolidateIssues}.
     * Returns {@code true} when existing and new issues share the same issue name and
     * normalized base URL (meaning Burp should keep the existing issue).
     */
    public static boolean shouldKeepExisting(
            String existingName,
            String existingBaseUrl,
            String newName,
            String newBaseUrl
    ) {
        if (existingName == null || newName == null) {
            return false;
        }
        if (!existingName.trim().equalsIgnoreCase(newName.trim())) {
            return false;
        }
        return normalizeBaseUrl(existingBaseUrl).equals(normalizeBaseUrl(newBaseUrl));
    }

    /**
     * Builds a compact combined REQUEST + RESPONSE block sized so fast passive endpoints
     * (e.g. {@code /autoscan} with 6,000-char limit) always receive BOTH the HTTP request
     * and the HTTP response status/security headers without response starvation.
     */
    public static String buildCompactPassiveContext(String guardedRequest, String guardedResponse) {
        String req = guardedRequest == null ? "" : guardedRequest.trim();
        String resp = guardedResponse == null ? "" : guardedResponse.trim();

        if (req.isEmpty() && resp.isEmpty()) {
            return "";
        }
        if (resp.isEmpty()) {
            return truncateChars(req, MAX_COMPACT_REQ_CHARS + MAX_COMPACT_RESP_CHARS, "request");
        }
        String reqSlice = truncateChars(req, MAX_COMPACT_REQ_CHARS, "request");
        String respSlice = truncateChars(resp, MAX_COMPACT_RESP_CHARS, "response");
        return "=== REQUEST ===\n" + reqSlice + "\n\n=== RESPONSE ===\n" + respSlice;
    }

    private static String truncateChars(String text, int maxChars, String label) {
        if (text.length() <= maxChars) {
            return text;
        }
        return text.substring(0, maxChars) + "\n[...passive " + label + " truncated at " + maxChars + " chars...]";
    }

    /**
     * Builds strictly HTML-escaped and secret-masked issue detail for Burp's AuditIssue viewer.
     * Uses only Burp's whitelisted formatting tags.
     */
    public static String buildSafeHtmlDetail(
            VulnCatalog rule,
            String risk,
            int confidence,
            String vulnTitle,
            String evidence,
            String verification,
            String fingerprintShort,
            String model
    ) {
        VulnCatalog r = rule == null ? VulnCatalog.GENERIC_PASSIVE_FINDING : rule;
        String safeRisk = escapeClean(risk == null || risk.isBlank() ? "Info" : risk);
        String confStr = confidence >= 0 ? (confidence + "%") : "N/A";
        String safeTitle = escapeClean(vulnTitle == null || vulnTitle.isBlank() ? r.shortDescription() : vulnTitle);
        String safeEvidence = escapeClean(evidence == null || evidence.isBlank() ? "(no additional evidence)" : evidence);
        String safeVerification = escapeClean(verification == null ? "" : verification);
        String safeFp = escapeClean(fingerprintShort == null ? "-" : fingerprintShort);
        String safeModel = escapeClean(model == null ? "-" : model);

        StringBuilder html = new StringBuilder(512);
        html.append("<p><b>Finding:</b> ").append(safeTitle).append("<br>");
        html.append("<b>Catalog Rule:</b> <code>").append(ReportExporter.escapeHtml(r.ruleId())).append("</code> ")
                .append("(").append(ReportExporter.escapeHtml(r.cweId()))
                .append(" / ").append(ReportExporter.escapeHtml(r.owaspRef())).append(")<br>");
        html.append("<b>Assessed Risk:</b> <b>").append(safeRisk).append("</b>")
                .append(" &nbsp;|&nbsp; <b>AI Confidence:</b> ").append(ReportExporter.escapeHtml(confStr))
                .append(" &nbsp;|&nbsp; <b>Model:</b> <code>").append(safeModel).append("</code>")
                .append(" &nbsp;|&nbsp; <b>FP:</b> <code>").append(safeFp).append("</code></p>");
        html.append("<p><b>Passive Evidence:</b><br>").append(safeEvidence.replace("\n", "<br>")).append("</p>");
        if (!safeVerification.isBlank()) {
            html.append("<p><b>Safe Manual Verification Steps:</b><br>")
                    .append(safeVerification.replace("\n", "<br>")).append("</p>");
        }
        return html.toString();
    }

    /**
     * Builds strictly HTML-escaped and secret-masked remediation guidance for Burp's AuditIssue viewer.
     */
    public static String buildSafeHtmlRemediation(VulnCatalog rule, String remediation, String verification) {
        VulnCatalog r = rule == null ? VulnCatalog.GENERIC_PASSIVE_FINDING : rule;
        String safeRem = escapeClean(
                remediation == null || remediation.isBlank()
                        ? "Review the endpoint configuration and apply defense-in-depth hardening per " + r.owaspRef() + "."
                        : remediation
        );
        StringBuilder html = new StringBuilder(384);
        html.append("<p>").append(safeRem.replace("\n", "<br>")).append("</p>");
        if (verification != null && !verification.isBlank()) {
            html.append("<p><b>Post-Fix Verification:</b><br>")
                    .append(escapeClean(verification).replace("\n", "<br>")).append("</p>");
        }
        html.append("<p><b>Reference:</b> ")
                .append(ReportExporter.escapeHtml(r.cweId()))
                .append(" &mdash; ")
                .append(ReportExporter.escapeHtml(r.owaspRef()))
                .append(" (<code>").append(ReportExporter.escapeHtml(r.helpUri())).append("</code>)</p>");
        return html.toString();
    }

    public static String buildSafeHtmlBackground(VulnCatalog rule) {
        VulnCatalog r = rule == null ? VulnCatalog.GENERIC_PASSIVE_FINDING : rule;
        return "<p><b>" + ReportExporter.escapeHtml(r.shortDescription()) + "</b></p>"
                + "<p>Reported passively by BurpAI Pro (" + ReportExporter.escapeHtml(r.ruleId())
                + " / " + ReportExporter.escapeHtml(r.cweId())
                + " / " + ReportExporter.escapeHtml(r.owaspRef())
                + "). No active attack payloads were sent to the target.</p>";
    }

    private static String escapeClean(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        return ReportExporter.escapeHtml(Sanitizer.sanitizeHttpText(raw.trim()));
    }
}
