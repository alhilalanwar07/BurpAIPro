package burp.client;

import burp.config.BurpAiConfig;
import burp.core.Sanitizer;
import burp.core.SessionContextTracker;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

/**
 * Resilient Java 21 AutoCloseable HTTP client for BurpAI Pro v2.1.1 contract:
 * - Sends schema_version=2, X-BurpAI-Token, and per-request X-BurpAI-Correlation UUID.
 * - Handles 426 (schema mismatch), 401 (auth), 429 (budget), and 503 (breaker open) cleanly.
 * - Retries 1x on transient 5xx/IOException with adaptive timeout for NVIDIA Thinking Mode.
 */
public final class AiHttpClient implements AutoCloseable {
    private static final int MAX_RETRIES = 1;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration ANALYZE_TIMEOUT = Duration.ofSeconds(50);
    private static final Duration THINKING_TIMEOUT = Duration.ofSeconds(125);
    private static final Duration TEST_TIMEOUT = Duration.ofSeconds(12);

    private final HttpClient httpClient;

    public AiHttpClient() {
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                .version(HttpClient.Version.HTTP_1_1)
                .build();
    }

    public record AiResult(
            boolean success,
            int statusCode,
            String status,
            String content,
            String errorMessage,
            long latencyMs,
            String risk,
            int confidence,
            String vuln,
            String evidence,
            String remediation,
            String verification,
            String reasoning
    ) {
        public boolean isClean() {
            if ("CLEAN".equalsIgnoreCase(risk)) {
                return true;
            }
            if (content == null || content.isBlank()) {
                return true;
            }
            String upper = content.toUpperCase();
            return upper.contains("RISK: CLEAN") || upper.trim().equals("CLEAN");
        }
    }

    public record HealthInfo(
            boolean reachable,
            int schemaVersion,
            String breakerState,
            boolean authRequired,
            long dailyTokensUsed,
            long dailyTokenCap,
            String rawBody,
            String errorMessage
    ) {
    }

    public AiResult sendAnalysis(BurpAiConfig config, String endpoint, String prompt, String rawContext) {
        return sendAnalysis(config, endpoint, prompt, rawContext, "", List.of());
    }

    public AiResult sendAnalysis(
            BurpAiConfig config,
            String endpoint,
            String prompt,
            String rawContext,
            String fingerprintShort
    ) {
        return sendAnalysis(config, endpoint, prompt, rawContext, fingerprintShort, List.of());
    }

    public AiResult sendAnalysis(
            BurpAiConfig config,
            String endpoint,
            String prompt,
            String rawContext,
            String fingerprintShort,
            List<SessionContextTracker.ContextTurn> historyContext
    ) {
        return sendAnalysis(config, endpoint, prompt, rawContext, fingerprintShort, historyContext, "");
    }

    public AiResult sendAnalysis(
            BurpAiConfig config,
            String endpoint,
            String prompt,
            String rawContext,
            String fingerprintShort,
            List<SessionContextTracker.ContextTurn> historyContext,
            String parameterHints
    ) {
        String sanitizedContext = Sanitizer.sanitizeHttpText(rawContext);
        boolean isAutoScan = "/autoscan".equals(endpoint);
        boolean useThinking = BurpAiConfig.MODE_NVIDIA.equals(config.getMode())
                && config.isNvidiaThinkingEnabled()
                && !isAutoScan;

        StringBuilder sb = new StringBuilder(sanitizedContext.length() + 640);
        sb.append("{")
                .append("\"schema_version\":").append(BurpAiConfig.SCHEMA_VERSION).append(",")
                .append("\"prompt\":\"").append(Sanitizer.jsonEscape(prompt)).append("\",")
                .append("\"context\":\"").append(Sanitizer.jsonEscape(sanitizedContext)).append("\",")
                .append("\"mode\":\"").append(Sanitizer.jsonEscape(config.getMode())).append("\",")
                .append("\"model\":\"").append(Sanitizer.jsonEscape(config.getModel())).append("\"");
        if (fingerprintShort != null && !fingerprintShort.isBlank()) {
            sb.append(",\"fingerprint\":\"").append(Sanitizer.jsonEscape(fingerprintShort)).append("\"");
        }
        if (parameterHints != null && !parameterHints.isBlank()) {
            sb.append(",\"parameter_hints\":\"").append(Sanitizer.jsonEscape(parameterHints)).append("\"");
        }
        if (BurpAiConfig.MODE_COMPAT.equals(config.getMode())) {
            sb.append(",\"base_url\":\"").append(Sanitizer.jsonEscape(config.getCustomBaseUrl())).append("\"");
        } else if (BurpAiConfig.MODE_NVIDIA.equals(config.getMode())) {
            sb.append(",\"base_url\":\"").append(Sanitizer.jsonEscape(BurpAiConfig.DEFAULT_NVIDIA_BASE_URL)).append("\"");
            sb.append(",\"enable_thinking\":").append(useThinking);
        }
        if (historyContext != null && !historyContext.isEmpty()) {
            sb.append(",\"history_context\":[");
            for (int i = 0; i < historyContext.size(); i++) {
                SessionContextTracker.ContextTurn turn = historyContext.get(i);
                if (i > 0) {
                    sb.append(',');
                }
                sb.append("{")
                        .append("\"method\":\"").append(Sanitizer.jsonEscape(turn.method())).append("\",")
                        .append("\"url\":\"").append(Sanitizer.jsonEscape(turn.url())).append("\",")
                        .append("\"status_code\":").append(turn.statusCode()).append(",")
                        .append("\"request_summary\":\"").append(Sanitizer.jsonEscape(turn.requestSummary())).append("\",")
                        .append("\"response_summary\":\"").append(Sanitizer.jsonEscape(turn.responseSummary())).append("\",")
                        .append("\"cookie_flags\":[");
                List<String> flags = turn.setCookieFlags();
                for (int j = 0; j < flags.size(); j++) {
                    if (j > 0) {
                        sb.append(',');
                    }
                    sb.append("\"").append(Sanitizer.jsonEscape(flags.get(j))).append("\"");
                }
                sb.append("]}");
            }
            sb.append("]");
        }
        sb.append("}");

        Duration timeout = useThinking ? THINKING_TIMEOUT : ANALYZE_TIMEOUT;
        return postJsonWithRetry(config, endpoint, sb.toString(), timeout, "result");
    }

    public AiResult testConnection(
            String serverUrl,
            String mode,
            String model,
            String customBaseUrl,
            String apiKey,
            String serverToken
    ) {
        BurpAiConfig temp = new BurpAiConfig();
        temp.setServerUrl(serverUrl);
        temp.setServerToken(serverToken);
        temp.setMode(mode);
        temp.setModel(model);
        temp.setCustomBaseUrl(customBaseUrl);
        temp.setApiKey(apiKey);

        StringBuilder sb = new StringBuilder(220);
        sb.append("{")
                .append("\"schema_version\":").append(BurpAiConfig.SCHEMA_VERSION).append(",")
                .append("\"mode\":\"").append(Sanitizer.jsonEscape(temp.getMode())).append("\",")
                .append("\"model\":\"").append(Sanitizer.jsonEscape(temp.getModel())).append("\"");
        if (BurpAiConfig.MODE_COMPAT.equals(temp.getMode())) {
            sb.append(",\"base_url\":\"").append(Sanitizer.jsonEscape(temp.getCustomBaseUrl())).append("\"");
        } else if (BurpAiConfig.MODE_NVIDIA.equals(temp.getMode())) {
            sb.append(",\"base_url\":\"").append(Sanitizer.jsonEscape(BurpAiConfig.DEFAULT_NVIDIA_BASE_URL)).append("\"");
        }
        sb.append("}");

        return postJsonWithRetry(temp, "/test-connection", sb.toString(), TEST_TIMEOUT, "message");
    }

    public HealthInfo fetchHealth(String serverUrl) {
        try {
            URI uri = URI.create(BurpAiConfig.normalizeServerUrl(serverUrl) + "/health");
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(uri)
                    .timeout(Duration.ofSeconds(5))
                    .GET()
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            String body = resp.body() == null ? "" : resp.body();
            if (resp.statusCode() != 200) {
                return new HealthInfo(false, -1, "unknown", false, 0, 0, body, "HTTP " + resp.statusCode());
            }
            int schemaVer = (int) Sanitizer.extractJsonLong(body, "schema_version");
            String breaker = Sanitizer.extractJsonString(body, "breaker");
            boolean authReq = body.contains("\"auth_required\":true") || body.contains("\"auth_required\": true");
            long used = Math.max(0L, Sanitizer.extractJsonLong(body, "daily_tokens_used"));
            long cap = Math.max(0L, Sanitizer.extractJsonLong(body, "daily_token_cap"));
            return new HealthInfo(true, schemaVer, breaker.isEmpty() ? "closed" : breaker, authReq, used, cap, body, "");
        } catch (Exception ex) {
            return new HealthInfo(false, -1, "unknown", false, 0, 0, "", ex.getMessage());
        }
    }

    private AiResult postJsonWithRetry(
            BurpAiConfig config,
            String endpoint,
            String jsonBody,
            Duration timeout,
            String primaryField
    ) {
        URI uri;
        try {
            uri = URI.create(config.getServerUrl() + endpoint);
        } catch (IllegalArgumentException ex) {
            return errorResult(0, "Server URL tidak valid: " + ex.getMessage(), 0);
        }

        String correlationId = UUID.randomUUID().toString();
        long startedNs = System.nanoTime();
        String lastError = "Unknown error";

        for (int attempt = 0; attempt <= MAX_RETRIES; attempt++) {
            try {
                HttpRequest.Builder reqBuilder = HttpRequest.newBuilder()
                        .uri(uri)
                        .timeout(timeout)
                        .header("Content-Type", "application/json")
                        .header("X-BurpAI-Correlation", correlationId)
                        .POST(HttpRequest.BodyPublishers.ofString(jsonBody));

                String serverToken = config.getServerToken();
                if (serverToken != null && !serverToken.isBlank()) {
                    reqBuilder.header("X-BurpAI-Token", serverToken);
                }

                String apiKey = config.getApiKey();
                if (apiKey != null && !apiKey.isBlank()) {
                    reqBuilder.header("X-API-Key", apiKey);
                }

                HttpResponse<String> response = httpClient.send(
                        reqBuilder.build(),
                        HttpResponse.BodyHandlers.ofString()
                );

                long elapsedMs = (System.nanoTime() - startedNs) / 1_000_000L;
                int code = response.statusCode();
                String body = response.body() == null ? "" : response.body();

                if (code >= 200 && code < 300) {
                    String status = Sanitizer.extractJsonString(body, "status");
                    String content = Sanitizer.extractJsonString(body, primaryField);
                    if (content.isEmpty()) {
                        content = body;
                    }
                    long serverLatency = Sanitizer.extractJsonLong(body, "latency_ms");
                    String risk = Sanitizer.extractJsonString(body, "risk");
                    long confLong = Sanitizer.extractJsonLong(body, "confidence");
                    int confidence = confLong >= 0 ? (int) Math.min(100, confLong) : -1;
                    String vuln = Sanitizer.extractJsonString(body, "vuln");
                    String evidence = Sanitizer.extractJsonString(body, "evidence");
                    String remediation = Sanitizer.extractJsonString(body, "remediation");
                    String verification = Sanitizer.extractJsonString(body, "verification");
                    String reasoning = Sanitizer.extractJsonString(body, "reasoning");

                    return new AiResult(
                            true,
                            code,
                            status.isEmpty() ? "ok" : status,
                            content,
                            "",
                            serverLatency >= 0 ? serverLatency : elapsedMs,
                            risk,
                            confidence,
                            vuln,
                            evidence,
                            remediation,
                            verification,
                            reasoning
                    );
                }

                String errMsg = Sanitizer.extractJsonString(body, "error");
                if (errMsg.isEmpty()) {
                    errMsg = Sanitizer.extractJsonString(body, "message");
                }
                if (errMsg.isEmpty()) {
                    errMsg = "HTTP " + code;
                }
                if (code == 426) {
                    return errorResult(code, "[426 Upgrade Required] " + errMsg, elapsedMs);
                }
                if (code == 401) {
                    return errorResult(code, "[401 Auth Token] " + errMsg + " (gunakan tombol Copy Token -> python/.env)", elapsedMs);
                }
                if (code == 429 && body.contains("budget_exhausted")) {
                    return errorResult(code, "[Budget Exhausted] " + errMsg, elapsedMs);
                }
                if (code == 503 && body.contains("breaker_open")) {
                    return errorResult(code, "[Circuit Breaker OPEN] " + errMsg, elapsedMs);
                }

                lastError = errMsg;
                if (code >= 500 && attempt < MAX_RETRIES) {
                    sleepQuietly(800);
                    continue;
                }
                return errorResult(code, errMsg, elapsedMs);

            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                long elapsedMs = (System.nanoTime() - startedNs) / 1_000_000L;
                return errorResult(0, "Request dibatalkan.", elapsedMs);
            } catch (IOException ex) {
                lastError = "Server Python tidak dapat dijangkau (" + ex.getClass().getSimpleName()
                        + (ex.getMessage() != null ? ": " + ex.getMessage() : "") + ")";
                if (attempt < MAX_RETRIES) {
                    sleepQuietly(800);
                }
            } catch (Exception ex) {
                long elapsedMs = (System.nanoTime() - startedNs) / 1_000_000L;
                return errorResult(0, "Error tidak terduga: " + ex.getMessage(), elapsedMs);
            }
        }

        long elapsedMs = (System.nanoTime() - startedNs) / 1_000_000L;
        return errorResult(0, lastError, elapsedMs);
    }

    public static AiResult errorResult(int code, String message, long latencyMs) {
        return new AiResult(false, code, "error", "", message, latencyMs, "", -1, "", "", "", "", "");
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }

    @Override
    public void close() {
        httpClient.close();
    }
}
