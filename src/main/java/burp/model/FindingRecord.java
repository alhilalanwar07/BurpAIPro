package burp.model;

import burp.core.ConfidenceFilter;
import burp.core.Sanitizer;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.UUID;

/**
 * Immutable domain model for an AI passive security finding (BurpAI Pro v2.1.1).
 * Preserves originalRisk alongside effective risk (post ConfidenceFilter) so findings
 * can be dynamically re-evaluated when the user changes Min Confidence Threshold.
 */
public record FindingRecord(
        String id,
        long timestampMillis,
        String method,
        String host,
        String url,
        String normalizedPath,
        String risk,
        String originalRisk,
        boolean downgradedToInfo,
        int confidence,
        String vuln,
        String evidence,
        String remediation,
        String verification,
        String reasoningTrace,
        String rawResultText,
        String sanitizedRequest,
        String sanitizedResponse,
        Status status,
        boolean fromCache,
        boolean restored,
        String provider,
        String model,
        long latencyMs,
        String fingerprintShort
) {
    public static final int MAX_REQUEST_CHARS = 16_384;
    public static final int MAX_RESPONSE_CHARS = 32_768;
    public static final int MAX_FIELD_CHARS = 4_096;

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());
    private static final DateTimeFormatter FULL_TIME_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    public enum Status {
        NEW("New"),
        REVIEWED("Reviewed"),
        FALSE_POSITIVE("False Positive"),
        FIXED("Fixed");

        private final String displayName;

        Status(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }

        public static Status fromString(String value) {
            if (value == null || value.isBlank()) {
                return NEW;
            }
            for (Status s : values()) {
                if (s.name().equalsIgnoreCase(value.trim()) || s.displayName.equalsIgnoreCase(value.trim())) {
                    return s;
                }
            }
            return NEW;
        }
    }

    public static FindingRecord create(
            long timestampMillis,
            String method,
            String host,
            String url,
            String normalizedPath,
            String risk,
            int confidence,
            String vuln,
            String evidence,
            String remediation,
            String verification,
            String reasoningTrace,
            String rawResultText,
            String rawRequest,
            String rawResponse,
            boolean fromCache,
            String provider,
            String model,
            long latencyMs,
            String fingerprintShort
    ) {
        return create(
                timestampMillis, method, host, url, normalizedPath,
                risk, confidence, ConfidenceFilter.DEFAULT_MIN_THRESHOLD,
                vuln, evidence, remediation, verification, reasoningTrace,
                rawResultText, rawRequest, rawResponse, fromCache,
                provider, model, latencyMs, fingerprintShort
        );
    }

    public static FindingRecord create(
            long timestampMillis,
            String method,
            String host,
            String url,
            String normalizedPath,
            String rawRisk,
            int confidence,
            int minConfidenceThreshold,
            String vuln,
            String evidence,
            String remediation,
            String verification,
            String reasoningTrace,
            String rawResultText,
            String rawRequest,
            String rawResponse,
            boolean fromCache,
            String provider,
            String model,
            long latencyMs,
            String fingerprintShort
    ) {
        int clampedConf = Math.max(-1, Math.min(100, confidence));
        ConfidenceFilter.Evaluation eval = ConfidenceFilter.evaluate(rawRisk, clampedConf, minConfidenceThreshold);

        return new FindingRecord(
                UUID.randomUUID().toString(),
                timestampMillis,
                safeUpper(method, "GET"),
                safe(host),
                safe(url),
                safe(normalizedPath),
                eval.effectiveRisk(),
                eval.originalRisk(),
                eval.downgradedToInfo(),
                clampedConf,
                safeOrDefault(vuln, "None"),
                cap(Sanitizer.sanitizeHttpText(safe(evidence)), MAX_FIELD_CHARS),
                cap(Sanitizer.sanitizeHttpText(safe(remediation)), MAX_FIELD_CHARS),
                cap(Sanitizer.sanitizeHttpText(safe(verification)), MAX_FIELD_CHARS),
                cap(Sanitizer.sanitizeHttpText(safe(reasoningTrace)), MAX_FIELD_CHARS),
                cap(Sanitizer.sanitizeHttpText(safe(rawResultText)), MAX_FIELD_CHARS * 2),
                cap(Sanitizer.sanitizeHttpText(safe(rawRequest)), MAX_REQUEST_CHARS),
                cap(Sanitizer.sanitizeHttpText(safe(rawResponse)), MAX_RESPONSE_CHARS),
                Status.NEW,
                fromCache,
                false,
                safe(provider),
                safe(model),
                Math.max(0L, latencyMs),
                safe(fingerprintShort)
        );
    }

    public FindingRecord withStatus(Status newStatus) {
        return new FindingRecord(
                id, timestampMillis, method, host, url, normalizedPath,
                risk, originalRisk, downgradedToInfo, confidence, vuln,
                evidence, remediation, verification, reasoningTrace, rawResultText,
                sanitizedRequest, sanitizedResponse,
                newStatus == null ? Status.NEW : newStatus,
                fromCache, restored, provider, model, latencyMs, fingerprintShort
        );
    }

    public FindingRecord reEvaluate(int newMinConfidenceThreshold) {
        ConfidenceFilter.Evaluation eval = ConfidenceFilter.evaluate(originalRisk, confidence, newMinConfidenceThreshold);
        if (eval.effectiveRisk().equals(risk) && eval.downgradedToInfo() == downgradedToInfo) {
            return this;
        }
        return new FindingRecord(
                id, timestampMillis, method, host, url, normalizedPath,
                eval.effectiveRisk(), eval.originalRisk(), eval.downgradedToInfo(),
                confidence, vuln, evidence, remediation, verification, reasoningTrace, rawResultText,
                sanitizedRequest, sanitizedResponse, status, fromCache, restored,
                provider, model, latencyMs, fingerprintShort
        );
    }

    public FindingRecord markRestored() {
        return new FindingRecord(
                id, timestampMillis, method, host, url, normalizedPath,
                risk, originalRisk, downgradedToInfo, confidence, vuln,
                evidence, remediation, verification, reasoningTrace, rawResultText,
                sanitizedRequest, sanitizedResponse, status, fromCache, true,
                provider, model, latencyMs, fingerprintShort
        );
    }

    public boolean isClean() {
        return "CLEAN".equalsIgnoreCase(risk);
    }

    public String formattedTime() {
        return TIME_FMT.format(Instant.ofEpochMilli(timestampMillis));
    }

    public String formattedFullTimestamp() {
        return FULL_TIME_FMT.format(Instant.ofEpochMilli(timestampMillis));
    }

    public String toJsonLine() {
        return "{"
                + "\"id\":\"" + Sanitizer.jsonEscape(id) + "\","
                + "\"ts\":" + timestampMillis + ","
                + "\"method\":\"" + Sanitizer.jsonEscape(method) + "\","
                + "\"host\":\"" + Sanitizer.jsonEscape(host) + "\","
                + "\"url\":\"" + Sanitizer.jsonEscape(url) + "\","
                + "\"normalizedPath\":\"" + Sanitizer.jsonEscape(normalizedPath) + "\","
                + "\"risk\":\"" + Sanitizer.jsonEscape(risk) + "\","
                + "\"originalRisk\":\"" + Sanitizer.jsonEscape(originalRisk) + "\","
                + "\"downgraded\":" + downgradedToInfo + ","
                + "\"confidence\":" + confidence + ","
                + "\"vuln\":\"" + Sanitizer.jsonEscape(vuln) + "\","
                + "\"evidence\":\"" + Sanitizer.jsonEscape(evidence) + "\","
                + "\"remediation\":\"" + Sanitizer.jsonEscape(remediation) + "\","
                + "\"verification\":\"" + Sanitizer.jsonEscape(verification) + "\","
                + "\"reasoningTrace\":\"" + Sanitizer.jsonEscape(reasoningTrace) + "\","
                + "\"rawResultText\":\"" + Sanitizer.jsonEscape(rawResultText) + "\","
                + "\"sanitizedRequest\":\"" + Sanitizer.jsonEscape(sanitizedRequest) + "\","
                + "\"sanitizedResponse\":\"" + Sanitizer.jsonEscape(sanitizedResponse) + "\","
                + "\"status\":\"" + Sanitizer.jsonEscape(status.name()) + "\","
                + "\"fromCache\":" + fromCache + ","
                + "\"provider\":\"" + Sanitizer.jsonEscape(provider) + "\","
                + "\"model\":\"" + Sanitizer.jsonEscape(model) + "\","
                + "\"latencyMs\":" + latencyMs + ","
                + "\"fp\":\"" + Sanitizer.jsonEscape(fingerprintShort) + "\""
                + "}";
    }

    public static FindingRecord fromJsonLine(String line) {
        if (line == null || line.isBlank() || !line.trim().startsWith("{")) {
            return null;
        }
        String id = Sanitizer.extractJsonString(line, "id");
        long ts = Sanitizer.extractJsonLong(line, "ts");
        if (id.isEmpty() || ts <= 0) {
            return null;
        }
        long conf = Sanitizer.extractJsonLong(line, "confidence");
        long lat = Sanitizer.extractJsonLong(line, "latencyMs");
        String effRisk = normalizeRisk(Sanitizer.extractJsonString(line, "risk"));
        String origRiskRaw = Sanitizer.extractJsonString(line, "originalRisk");
        String origRisk = origRiskRaw.isEmpty() ? effRisk : normalizeRisk(origRiskRaw);

        return new FindingRecord(
                id,
                ts,
                safeUpper(Sanitizer.extractJsonString(line, "method"), "GET"),
                Sanitizer.extractJsonString(line, "host"),
                Sanitizer.extractJsonString(line, "url"),
                Sanitizer.extractJsonString(line, "normalizedPath"),
                effRisk,
                origRisk,
                extractJsonBoolean(line, "downgraded"),
                conf >= 0 ? (int) Math.min(100, conf) : -1,
                safeOrDefault(Sanitizer.extractJsonString(line, "vuln"), "None"),
                Sanitizer.extractJsonString(line, "evidence"),
                Sanitizer.extractJsonString(line, "remediation"),
                Sanitizer.extractJsonString(line, "verification"),
                Sanitizer.extractJsonString(line, "reasoningTrace"),
                Sanitizer.extractJsonString(line, "rawResultText"),
                Sanitizer.extractJsonString(line, "sanitizedRequest"),
                Sanitizer.extractJsonString(line, "sanitizedResponse"),
                Status.fromString(Sanitizer.extractJsonString(line, "status")),
                extractJsonBoolean(line, "fromCache"),
                true,
                Sanitizer.extractJsonString(line, "provider"),
                Sanitizer.extractJsonString(line, "model"),
                Math.max(0L, lat),
                Sanitizer.extractJsonString(line, "fp")
        );
    }

    private static boolean extractJsonBoolean(String json, String key) {
        String needle = "\"" + key + "\":";
        int idx = json.indexOf(needle);
        if (idx < 0) {
            return false;
        }
        String rest = json.substring(idx + needle.length()).trim();
        return rest.startsWith("true");
    }

    public static String normalizeRisk(String risk) {
        return ConfidenceFilter.normalizeRisk(risk);
    }

    private static String cap(String text, int maxChars) {
        if (text.length() <= maxChars) {
            return text;
        }
        return text.substring(0, maxChars) + "\n[…record capped at " + maxChars + " chars…]";
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    private static String safeOrDefault(String s, String def) {
        return (s == null || s.isBlank()) ? def : s.trim();
    }

    private static String safeUpper(String s, String def) {
        return (s == null || s.isBlank()) ? def : s.trim().toUpperCase(Locale.ROOT);
    }
}
