package burp.scanner;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.core.HeaderSecurityComparator;
import burp.core.PayloadGuard;
import burp.core.RepeaterRequestPreparer;
import burp.core.Sanitizer;

import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;

/**
 * Guided Remediation Re-Check Runner (Feature #11 — BurpAI Pro v2.1.1).
 *
 * <p>Strictly non-destructive and always user-confirmed: replays the exact original request
 * (with optional auth header removal), never injects attack payloads, executes asynchronously
 * off the Swing EDT, and produces a Before vs After security header & cookie comparison.</p>
 */
public final class SafeRemediationChecker {

    public record ReCheckResult(
            boolean success,
            String errorMessage,
            long latencyMs,
            boolean includeAuthHeaders,
            HeaderSecurityComparator.ComparisonReport report,
            String sanitizedAfterResponse,
            String formattedReport
    ) {
        public static ReCheckResult failure(String error, long latencyMs, boolean includeAuth) {
            return new ReCheckResult(false, error, latencyMs, includeAuth, null, "", "");
        }
    }

    private final MontoyaApi api;
    private final ExecutorService executor;
    private final Consumer<String> infoLogger;
    private final Consumer<String> errorLogger;

    public SafeRemediationChecker(
            MontoyaApi api,
            ExecutorService executor,
            Consumer<String> infoLogger,
            Consumer<String> errorLogger
    ) {
        this.api = Objects.requireNonNull(api, "api");
        this.executor = Objects.requireNonNull(executor, "executor");
        this.infoLogger = infoLogger != null ? infoLogger : msg -> {};
        this.errorLogger = errorLogger != null ? errorLogger : msg -> {};
    }

    /**
     * Replays {@code originalRequest} asynchronously on a background worker thread and compares
     * security posture against {@code beforeSanitizedResponse}.
     */
    public void runReCheckAsync(
            HttpRequest originalRequest,
            String beforeSanitizedResponse,
            boolean includeAuthHeaders,
            Consumer<ReCheckResult> callback
    ) {
        Objects.requireNonNull(callback, "callback");
        if (originalRequest == null) {
            callback.accept(ReCheckResult.failure("Live HttpRequest tidak tersedia.", 0L, includeAuthHeaders));
            return;
        }

        executor.submit(() -> {
            long started = System.nanoTime();
            try {
                HttpRequest prepared = prepareRequest(originalRequest, includeAuthHeaders);
                String method = prepared.method();
                String url = prepared.url();

                infoLogger.accept("[Remediation Re-Check] Mengirim ulang non-destruktif: "
                        + method + " " + url + " (includeAuth=" + includeAuthHeaders + ")");

                HttpRequestResponse rr = api.http().sendRequest(prepared);
                long latencyMs = (System.nanoTime() - started) / 1_000_000L;

                if (rr == null || !rr.hasResponse() || rr.response() == null) {
                    String err = "Server target tidak mengembalikan HTTP response (timeout atau koneksi gagal).";
                    errorLogger.accept("[Remediation Re-Check] " + err + " (" + method + " " + url + ")");
                    callback.accept(ReCheckResult.failure(err, latencyMs, includeAuthHeaders));
                    return;
                }

                String rawAfter = rr.response().toString();
                PayloadGuard.GuardResult guardedAfter = PayloadGuard.guardResponse(rawAfter);
                String comparableAfter = guardedAfter.skipped()
                        ? extractHeaderBlockOnly(rawAfter)
                        : guardedAfter.text();

                HeaderSecurityComparator.ComparisonReport report =
                        HeaderSecurityComparator.compareRawResponses(beforeSanitizedResponse, comparableAfter);
                String formatted = HeaderSecurityComparator.formatReport(
                        method, url, includeAuthHeaders, latencyMs, report
                );
                String sanitizedAfter = Sanitizer.sanitizeHttpText(
                        comparableAfter.length() > 8192 ? comparableAfter.substring(0, 8192) + "\n[...truncated...]" : comparableAfter
                );

                infoLogger.accept(String.format(
                        "[Remediation Re-Check] Selesai (%dms) | %s %s | Outcome=%s (Improved=%d, Regressed=%d, Weak=%d)",
                        latencyMs, method, url, report.outcome().name(),
                        report.improvedCount(), report.regressedCount(), report.remainingWeakCount()
                ));

                callback.accept(new ReCheckResult(
                        true, "", latencyMs, includeAuthHeaders, report, sanitizedAfter, formatted
                ));
            } catch (Exception ex) {
                long latencyMs = (System.nanoTime() - started) / 1_000_000L;
                String err = "Gagal melakukan Remediation Re-Check: " + ex.getClass().getSimpleName()
                        + (ex.getMessage() != null ? " — " + ex.getMessage() : "");
                errorLogger.accept("[Remediation Re-Check] " + err);
                callback.accept(ReCheckResult.failure(err, latencyMs, includeAuthHeaders));
            }
        });
    }

    private static HttpRequest prepareRequest(HttpRequest original, boolean includeAuthHeaders) {
        if (includeAuthHeaders) {
            return original;
        }
        HttpRequest stripped = original;
        for (HttpHeader header : original.headers()) {
            if (RepeaterRequestPreparer.isAuthHeader(header.name())) {
                stripped = stripped.withRemovedHeader(header.name());
            }
        }
        return stripped;
    }

    private static String extractHeaderBlockOnly(String rawHttp) {
        if (rawHttp == null || rawHttp.isEmpty()) {
            return "";
        }
        int crlf = rawHttp.indexOf("\r\n\r\n");
        if (crlf >= 0) {
            return rawHttp.substring(0, crlf) + "\r\n\r\n[...binary body omitted...]";
        }
        int lf = rawHttp.indexOf("\n\n");
        if (lf >= 0) {
            return rawHttp.substring(0, lf) + "\n\n[...binary body omitted...]";
        }
        return rawHttp.length() > 4096 ? rawHttp.substring(0, 4096) : rawHttp;
    }
}
