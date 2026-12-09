package burp.scanner;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.client.AiHttpClient;
import burp.config.BurpAiConfig;
import burp.core.AnalysisCache;
import burp.core.ConfidenceFilter;
import burp.core.ParameterRiskAnalyzer;
import burp.core.PassiveIssueDeduplicator;
import burp.core.PayloadGuard;
import burp.core.RequestFingerprinter;
import burp.core.SessionContextTracker;
import burp.model.FindingRecord;
import burp.model.VulnCatalog;
import burp.report.ReportExporter;

import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Native Montoya 2026.7 PassiveScanCheck integration (Feature #10 — BurpAI Pro v2.1.1).
 *
 * <p>Strictly passive: analyzes existing {@link HttpRequestResponse} pairs provided by Burp Scanner
 * without sending any outbound requests to the target application. Shares {@link AnalysisCache},
 * {@link PayloadGuard}, {@link RequestFingerprinter}, {@link ConfidenceFilter}, {@link VulnCatalog},
 * and {@link PassiveIssueDeduplicator} so findings remain fast, deduplicated, and low-noise.</p>
 */
public final class BurpAiPassiveScanCheck implements PassiveScanCheck {
    public static final String CHECK_NAME = "BurpAI Pro Passive Security Check";
    private static final int DEFAULT_MAX_CONCURRENT = 3;
    private static final long PERMIT_ACQUIRE_TIMEOUT_MS = 25_000L;
    private static final long CACHE_WAITER_TIMEOUT_MS = 45_000L;

    private static final Set<String> STATIC_EXTENSIONS = Set.of(
            ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".webp", ".map"
    );

    @FunctionalInterface
    public interface FindingRecorder {
        FindingRecord record(
                String method,
                String host,
                String url,
                RequestFingerprinter.FingerprintResult fp,
                AiHttpClient.AiResult result,
                String rawReq,
                String rawResp,
                boolean fromCache,
                HttpRequest liveRequest
        );
    }

    private final BurpAiConfig config;
    private final AiHttpClient httpClient;
    private final AnalysisCache<AiHttpClient.AiResult> analysisCache;
    private final SessionContextTracker sessionContextTracker;
    private final PassiveIssueDeduplicator deduplicator;
    private final FindingRecorder findingRecorder;
    private final Consumer<String> infoLogger;
    private final Consumer<String> errorLogger;
    private final Semaphore concurrencyLimiter;

    public BurpAiPassiveScanCheck(
            BurpAiConfig config,
            AiHttpClient httpClient,
            AnalysisCache<AiHttpClient.AiResult> analysisCache,
            SessionContextTracker sessionContextTracker,
            PassiveIssueDeduplicator deduplicator,
            FindingRecorder findingRecorder,
            Consumer<String> infoLogger,
            Consumer<String> errorLogger
    ) {
        this(
                config,
                httpClient,
                analysisCache,
                sessionContextTracker,
                deduplicator,
                findingRecorder,
                infoLogger,
                errorLogger,
                DEFAULT_MAX_CONCURRENT
        );
    }

    public BurpAiPassiveScanCheck(
            BurpAiConfig config,
            AiHttpClient httpClient,
            AnalysisCache<AiHttpClient.AiResult> analysisCache,
            SessionContextTracker sessionContextTracker,
            PassiveIssueDeduplicator deduplicator,
            FindingRecorder findingRecorder,
            Consumer<String> infoLogger,
            Consumer<String> errorLogger,
            int maxConcurrentScans
    ) {
        this.config = Objects.requireNonNull(config, "config");
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
        this.analysisCache = Objects.requireNonNull(analysisCache, "analysisCache");
        this.sessionContextTracker = Objects.requireNonNull(sessionContextTracker, "sessionContextTracker");
        this.deduplicator = Objects.requireNonNull(deduplicator, "deduplicator");
        this.findingRecorder = Objects.requireNonNull(findingRecorder, "findingRecorder");
        this.infoLogger = infoLogger != null ? infoLogger : msg -> {};
        this.errorLogger = errorLogger != null ? errorLogger : msg -> {};
        this.concurrencyLimiter = new Semaphore(Math.max(1, maxConcurrentScans), true);
    }

    @Override
    public String checkName() {
        return CHECK_NAME;
    }

    @Override
    public AuditResult doCheck(HttpRequestResponse baseRequestResponse) {
        if (config.isPauseAiEnabled() || !config.isPassiveScannerEnabled()) {
            return AuditResult.auditResult();
        }
        if (baseRequestResponse == null || baseRequestResponse.request() == null) {
            return AuditResult.auditResult();
        }

        HttpRequest request = baseRequestResponse.request();
        if (isStaticAsset(request.path())) {
            return AuditResult.auditResult();
        }

        try {
            PayloadGuard.GuardResult reqGuard = PayloadGuard.guardRequest(request.toString());
            if (reqGuard.skipped()) {
                return AuditResult.auditResult();
            }

            String guardedRespText = "";
            if (baseRequestResponse.hasResponse() && baseRequestResponse.response() != null) {
                PayloadGuard.GuardResult respGuard = PayloadGuard.guardResponse(baseRequestResponse.response().toString());
                if (!respGuard.skipped()) {
                    guardedRespText = respGuard.text();
                }
            }

            String method = request.method();
            String url = request.url();
            String host = baseRequestResponse.httpService() != null
                    ? baseRequestResponse.httpService().host()
                    : (request.httpService() != null ? request.httpService().host() : "");
            String fpMode = guardedRespText.isEmpty() ? "AUTOSCAN" : "PASSIVE_SCAN";
            RequestFingerprinter.FingerprintResult fp = RequestFingerprinter.fromRawHttpRequest(
                    fpMode, config.getModel(), reqGuard.text()
            );

            AnalysisCache.LookupResult<AiHttpClient.AiResult> lookup = resolveAnalysis(
                    host, fp, reqGuard.text(), guardedRespText
            );
            if (lookup == null) {
                return AuditResult.auditResult();
            }

            AiHttpClient.AiResult result = lookup.value();
            if (result == null || !result.success()) {
                if (result != null && result.errorMessage() != null && !result.errorMessage().isBlank()) {
                    errorLogger.accept("[PassiveScanCheck] Gagal (" + method + " " + url + "): " + result.errorMessage());
                }
                return AuditResult.auditResult();
            }

            FindingRecord saved = findingRecorder.record(
                    method,
                    host,
                    url,
                    fp,
                    result,
                    reqGuard.text(),
                    guardedRespText,
                    lookup.fromCache(),
                    request
            );

            ConfidenceFilter.Evaluation eval = ConfidenceFilter.evaluate(
                    result.risk(),
                    result.confidence(),
                    config.getMinConfidenceThreshold()
            );

            if (saved.isClean() || !eval.eligibleAsBurpIssue()) {
                if (!saved.isClean() && saved.downgradedToInfo()) {
                    infoLogger.accept(
                            "[PassiveScanCheck] Ditahan sebagai Info di History (confidence "
                                    + result.confidence() + "% < " + config.getMinConfidenceThreshold()
                                    + "%): " + method + " " + url
                    );
                }
                return AuditResult.auditResult();
            }

            VulnCatalog rule = VulnCatalog.classify(result.vuln(), result.evidence());
            if (!deduplicator.markIfNew(rule.ruleId(), url)) {
                infoLogger.accept(
                        "[PassiveScanCheck] Duplicate issue suppressed (" + rule.ruleId()
                                + " @ " + PassiveIssueDeduplicator.normalizeBaseUrl(url) + ")"
                );
                return AuditResult.auditResult();
            }

            AuditIssueSeverity severity = mapSeverity(eval.effectiveRisk());
            AuditIssueConfidence confidence = mapConfidence(eval.band());
            String issueName = PassiveIssueDeduplicator.formatIssueName(rule);
            String detailHtml = PassiveIssueDeduplicator.buildSafeHtmlDetail(
                    rule,
                    eval.effectiveRisk(),
                    result.confidence(),
                    result.vuln(),
                    result.evidence(),
                    result.verification(),
                    fp.shortHex(),
                    config.getModel()
            );
            String remediationHtml = PassiveIssueDeduplicator.buildSafeHtmlRemediation(
                    rule,
                    result.remediation(),
                    result.verification()
            );
            String backgroundHtml = PassiveIssueDeduplicator.buildSafeHtmlBackground(rule);
            String remediationBackground = "<p>Apply defense-in-depth controls aligned with "
                    + ReportExporter.escapeHtml(rule.owaspRef()) + " and verify passively after remediation.</p>";

            AuditIssue issue = AuditIssue.auditIssue(
                    issueName,
                    detailHtml,
                    remediationHtml,
                    url,
                    severity,
                    confidence,
                    backgroundHtml,
                    remediationBackground,
                    severity,
                    baseRequestResponse
            );

            String cacheTag = lookup.coalesced() ? "COALESCED" : (lookup.fromCache() ? "CACHE_HIT" : "LIVE");
            infoLogger.accept(String.format(
                    "[PassiveScanCheck] Reported Issue: %s (%s / %s / %d%% | %s | fp=%s) @ %s",
                    issueName, severity, confidence, result.confidence(), cacheTag, fp.shortHex(), url
            ));
            return AuditResult.auditResult(issue);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return AuditResult.auditResult();
        } catch (Exception ex) {
            errorLogger.accept("[PassiveScanCheck] Unexpected error: " + ex.getClass().getSimpleName()
                    + (ex.getMessage() != null ? " — " + ex.getMessage() : ""));
            return AuditResult.auditResult();
        }
    }

    @Override
    public ConsolidationAction consolidateIssues(AuditIssue existingIssue, AuditIssue newIssue) {
        if (existingIssue == null || newIssue == null) {
            return ConsolidationAction.KEEP_BOTH;
        }
        boolean duplicate = PassiveIssueDeduplicator.shouldKeepExisting(
                existingIssue.name(),
                existingIssue.baseUrl(),
                newIssue.name(),
                newIssue.baseUrl()
        );
        return duplicate ? ConsolidationAction.KEEP_EXISTING : ConsolidationAction.KEEP_BOTH;
    }

    private AnalysisCache.LookupResult<AiHttpClient.AiResult> resolveAnalysis(
            String host,
            RequestFingerprinter.FingerprintResult fp,
            String guardedReq,
            String guardedResp
    ) throws InterruptedException {
        if (config.isCacheEnabled()) {
            AiHttpClient.AiResult fastHit = analysisCache.get(fp.sha256Hex());
            if (fastHit != null) {
                return new AnalysisCache.LookupResult<>(fastHit, true, false);
            }
        }

        if (!concurrencyLimiter.tryAcquire(PERMIT_ACQUIRE_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
            infoLogger.accept("[PassiveScanCheck] Skipped (AI concurrency busy > " + PERMIT_ACQUIRE_TIMEOUT_MS + "ms) fp=" + fp.shortHex());
            return null;
        }
        try {
            String compactContext = PassiveIssueDeduplicator.buildCompactPassiveContext(guardedReq, guardedResp);
            List<SessionContextTracker.ContextTurn> history = config.isContextAwareEnabled()
                    ? sessionContextTracker.getRecentTurns(host)
                    : List.of();
            String paramHints = ParameterRiskAnalyzer.formatCompactHintsForAi(
                    ParameterRiskAnalyzer.analyzeRawHttpRequest(guardedReq)
            );
            String prompt = "Passive Security Audit (Request & Response headers/body)";

            if (!config.isCacheEnabled()) {
                AiHttpClient.AiResult direct = httpClient.sendAnalysis(
                        config, "/autoscan", prompt, compactContext, fp.shortHex(), history, paramHints
                );
                return new AnalysisCache.LookupResult<>(direct, false, false);
            }

            try {
                return analysisCache.getOrCompute(
                        fp.sha256Hex(),
                        fp.normalizedPath(),
                        () -> httpClient.sendAnalysis(
                                config, "/autoscan", prompt, compactContext, fp.shortHex(), history, paramHints
                        ),
                        CACHE_WAITER_TIMEOUT_MS
                );
            } catch (CompletionException ce) {
                Throwable cause = ce.getCause() != null ? ce.getCause() : ce;
                AiHttpClient.AiResult err = AiHttpClient.errorResult(
                        0,
                        "PassiveScanCheck cache waiter error: " + cause.getClass().getSimpleName()
                                + (cause.getMessage() != null ? " — " + cause.getMessage() : ""),
                        0
                );
                return new AnalysisCache.LookupResult<>(err, false, false);
            }
        } finally {
            concurrencyLimiter.release();
        }
    }

    static AuditIssueSeverity mapSeverity(String risk) {
        if (risk == null) {
            return AuditIssueSeverity.INFORMATION;
        }
        return switch (risk.trim().toUpperCase(Locale.ROOT)) {
            case "CRITICAL", "HIGH" -> AuditIssueSeverity.HIGH;
            case "MEDIUM" -> AuditIssueSeverity.MEDIUM;
            case "LOW" -> AuditIssueSeverity.LOW;
            default -> AuditIssueSeverity.INFORMATION;
        };
    }

    static AuditIssueConfidence mapConfidence(ConfidenceFilter.ConfidenceBand band) {
        if (band == null) {
            return AuditIssueConfidence.TENTATIVE;
        }
        return switch (band) {
            case CERTAIN -> AuditIssueConfidence.CERTAIN;
            case FIRM -> AuditIssueConfidence.FIRM;
            case LOW_INFO_ONLY -> AuditIssueConfidence.TENTATIVE;
        };
    }

    private static boolean isStaticAsset(String path) {
        if (path == null || path.isEmpty()) {
            return false;
        }
        int qIdx = path.indexOf('?');
        String cleanPath = (qIdx >= 0 ? path.substring(0, qIdx) : path).toLowerCase(Locale.ROOT);
        for (String ext : STATIC_EXTENSIONS) {
            if (cleanPath.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }
}
