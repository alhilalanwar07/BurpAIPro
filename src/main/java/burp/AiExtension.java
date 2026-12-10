package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.Registration;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.client.AiHttpClient;
import burp.config.BurpAiConfig;
import burp.core.AnalysisCache;
import burp.core.ApiSurfaceExtractor;
import burp.core.ConfidenceFilter;
import burp.core.ParameterRiskAnalyzer;
import burp.core.PassiveIssueDeduplicator;
import burp.core.PayloadGuard;
import burp.core.RepeaterRequestPreparer;
import burp.core.RequestFingerprinter;
import burp.core.RequestQueueManager;
import burp.core.Sanitizer;
import burp.core.SessionAuthDetector;
import burp.core.SessionContextTracker;
import burp.model.FindingRecord;
import burp.model.FindingStore;
import burp.scanner.BurpAiPassiveScanCheck;
import burp.scanner.SafeRemediationChecker;
import burp.ui.DashboardPanel;
import burp.ui.HistoryPanel;
import burp.ui.InventoryPanel;
import burp.ui.SettingsPanel;

import javax.swing.*;
import java.awt.*;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * BurpAI Pro v2.1 — Thin Composition Root (Java 21 LTS + Montoya API 2026.7).
 * Fase 1 (#1–#4): Settings Tab + Queue/Debounce + PayloadGuard/Fingerprinter/Cache + History Panel & FindingStore.
 */
public class AiExtension implements BurpExtension, ContextMenuItemsProvider, HttpHandler {
    private static final long DEFAULT_WAITER_TIMEOUT_MS = 55_000L;
    private static final long THINKING_WAITER_TIMEOUT_MS = 130_000L;
    private static final int MAX_LIVE_REPEATER_REQUESTS = 500;

    private static final Set<String> STATIC_EXTENSIONS = Set.of(
            ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".webp", ".map"
    );

    private MontoyaApi api;
    private BurpAiConfig config;
    private AiHttpClient httpClient;
    private AnalysisCache<AiHttpClient.AiResult> analysisCache;
    private SessionContextTracker sessionContextTracker;
    private ApiSurfaceExtractor apiSurfaceExtractor;
    private SessionAuthDetector sessionAuthDetector;
    private PassiveIssueDeduplicator passiveIssueDeduplicator;
    private SafeRemediationChecker safeRemediationChecker;
    private Registration passiveScanRegistration;
    private FindingStore findingStore;
    private Path projectFindingsPath;
    private RequestQueueManager queueManager;
    private ExecutorService connectionTestExecutor;
    private volatile DashboardPanel dashboardPanel;
    private volatile AiHttpClient.HealthInfo latestHealth;
    private final Object liveRequestLock = new Object();
    private final Map<String, HttpRequest> liveRequestIndex = new LinkedHashMap<>(64, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, HttpRequest> eldest) {
            return size() > MAX_LIVE_REPEATER_REQUESTS;
        }
    };

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.config = new BurpAiConfig();
        this.config.loadFromPreferences(api.persistence().preferences());
        this.httpClient = new AiHttpClient();
        this.analysisCache = new AnalysisCache<>(res ->
                res != null && res.success() && !"Parse error".equalsIgnoreCase(res.vuln())
        );
        this.sessionContextTracker = new SessionContextTracker();
        this.apiSurfaceExtractor = new ApiSurfaceExtractor();
        this.sessionAuthDetector = new SessionAuthDetector();
        this.passiveIssueDeduplicator = new PassiveIssueDeduplicator();

        this.projectFindingsPath = FindingStore.resolveDefaultProjectPath(resolveProjectId(api));
        this.findingStore = new FindingStore();
        this.findingStore.setErrorLogger(msg -> api.logging().logToError("[BurpAI Store] " + msg));
        this.findingStore.configurePersistence(config.isPersistFindingsEnabled(), projectFindingsPath);
        int restoredCount = this.findingStore.loadFromDiskIfEnabled();

        this.queueManager = new RequestQueueManager(
                RequestQueueManager.DEFAULT_MAX_CONCURRENT,
                RequestQueueManager.DEFAULT_DEBOUNCE_MS,
                RequestQueueManager.DEFAULT_MAX_QUEUE_SIZE
        );
        this.queueManager.setErrorLogger(msg -> api.logging().logToError("[BurpAI Queue] " + msg));
        this.connectionTestExecutor = Executors.newVirtualThreadPerTaskExecutor();
        this.safeRemediationChecker = new SafeRemediationChecker(
                api,
                connectionTestExecutor,
                this::logInfo,
                msg -> api.logging().logToError("[BurpAI Pro] " + msg)
        );

        api.extension().setName("BurpAI Pro v2");
        api.userInterface().registerContextMenuItemsProvider(this);
        api.http().registerHttpHandler(this);
        String passiveStatus = registerNativePassiveScanner(api);
        api.extension().registerUnloadingHandler(this::shutdownGracefully);

        SwingUtilities.invokeLater(() -> {
            JTabbedPane tabs = new JTabbedPane();
            HistoryPanel historyPanel = new HistoryPanel(
                    findingStore,
                    resolveProjectName(api),
                    connectionTestExecutor,
                    new HistoryPanel.RepeaterSender() {
                        @Override
                        public boolean hasLiveRequest(String findingId) {
                            synchronized (liveRequestLock) {
                                return liveRequestIndex.containsKey(findingId);
                            }
                        }

                        @Override
                        public boolean sendToRepeater(String findingId, String tabName, boolean includeAuthHeaders) {
                            HttpRequest req;
                            synchronized (liveRequestLock) {
                                req = liveRequestIndex.get(findingId);
                            }
                            if (req == null) {
                                return false;
                            }
                            HttpRequest prepared = req;
                            if (!includeAuthHeaders) {
                                for (HttpHeader header : req.headers()) {
                                    if (RepeaterRequestPreparer.isAuthHeader(header.name())) {
                                        prepared = prepared.withRemovedHeader(header.name());
                                    }
                                }
                            }
                            api.repeater().sendToRepeater(prepared, tabName);
                            logInfo("Dibuka di Repeater: " + tabName + " (includeAuth=" + includeAuthHeaders + ")");
                            return true;
                        }
                    },
                    new HistoryPanel.RemediationReChecker() {
                        @Override
                        public boolean hasLiveRequest(String findingId) {
                            synchronized (liveRequestLock) {
                                return liveRequestIndex.containsKey(findingId);
                            }
                        }

                        @Override
                        public void executeReCheckAsync(
                                String findingId,
                                String beforeSanitizedResponse,
                                boolean includeAuthHeaders,
                                java.util.function.Consumer<SafeRemediationChecker.ReCheckResult> onComplete
                        ) {
                            HttpRequest req;
                            synchronized (liveRequestLock) {
                                req = liveRequestIndex.get(findingId);
                            }
                            safeRemediationChecker.runReCheckAsync(req, beforeSanitizedResponse, includeAuthHeaders, onComplete);
                        }
                    }
            );

            DashboardPanel dash = new DashboardPanel(
                    config,
                    findingStore,
                    analysisCache,
                    queueManager,
                    apiSurfaceExtractor,
                    httpClient,
                    connectionTestExecutor,
                    new DashboardPanel.HistoryNavigator() {
                        @Override
                        public void openHistoryForCategory(burp.model.VulnCatalog rule) {
                            historyPanel.filterByCategory(rule);
                            tabs.setSelectedComponent(historyPanel);
                        }

                        @Override
                        public void openHistoryForRisk(String risk) {
                            historyPanel.filterByRisk(risk);
                            tabs.setSelectedComponent(historyPanel);
                        }

                        @Override
                        public void openHistoryForHost(String host) {
                            historyPanel.filterByHost(host);
                            tabs.setSelectedComponent(historyPanel);
                        }
                    }
            );
            this.dashboardPanel = dash;
            AiHttpClient.HealthInfo initialHealth = this.latestHealth;
            if (initialHealth != null) {
                dash.updateServerHealth(initialHealth);
            }

            SettingsPanel settingsPanel = new SettingsPanel(
                    api,
                    config,
                    httpClient,
                    queueManager,
                    analysisCache,
                    connectionTestExecutor,
                    () -> {
                        findingStore.configurePersistence(config.isPersistFindingsEnabled(), projectFindingsPath);
                        int reEvaluated = findingStore.reEvaluateThreshold(config.getMinConfidenceThreshold());
                        dash.refreshMetrics();
                        logInfo("Konfigurasi diperbarui: " + config.getServerUrl()
                                + " | mode=" + config.getMode()
                                + " | model=" + config.getModel()
                                + " | minConf=" + config.getMinConfidenceThreshold() + "%"
                                + (reEvaluated > 0 ? " (" + reEvaluated + " history re-evaluated)" : "")
                                + " | cache=" + config.isCacheEnabled()
                                + " | persist=" + config.isPersistFindingsEnabled()
                                + " | passiveScanner=" + config.isPassiveScannerEnabled()
                                + " | autoScan=" + config.isAutoScanEnabled());
                    },
                    () -> {
                        if (passiveIssueDeduplicator != null) {
                            passiveIssueDeduplicator.clear();
                        }
                        if (sessionAuthDetector != null) {
                            sessionAuthDetector.clear();
                        }
                        dash.refreshMetrics();
                    }
            );

            InventoryPanel inventoryPanel = new InventoryPanel(
                    apiSurfaceExtractor,
                    resolveProjectName(api),
                    connectionTestExecutor
            );

            tabs.addTab("Dashboard", dash);
            tabs.addTab("Settings", settingsPanel);
            tabs.addTab(formatHistoryTabTitle(), historyPanel);
            tabs.addTab(formatInventoryTabTitle(), inventoryPanel);

            findingStore.addChangeListener(() ->
                    SwingUtilities.invokeLater(() -> {
                        int idx = tabs.indexOfComponent(historyPanel);
                        if (idx >= 0) {
                            String nextTitle = formatHistoryTabTitle();
                            if (!nextTitle.equals(tabs.getTitleAt(idx))) {
                                tabs.setTitleAt(idx, nextTitle);
                            }
                        }
                    })
            );
            apiSurfaceExtractor.addChangeListener(() ->
                    SwingUtilities.invokeLater(() -> {
                        int idx = tabs.indexOfComponent(inventoryPanel);
                        if (idx >= 0) {
                            String nextTitle = formatInventoryTabTitle();
                            if (!nextTitle.equals(tabs.getTitleAt(idx))) {
                                tabs.setTitleAt(idx, nextTitle);
                            }
                        }
                    })
            );

            api.userInterface().applyThemeToComponent(tabs);
            api.userInterface().registerSuiteTab("BurpAI Pro", tabs);
        });

        logInfo("Loaded v2.1.1 COMPLETE (Java 21 / Montoya 2026.7 | 14/14 Features: Dashboard + Settings + History + Inventory + PassiveScan + Re-Check + ASVS V2/V3) | Mode: "
                + config.getMode() + " | Model: " + config.getModel()
                + " | Persist: " + (config.isPersistFindingsEnabled() ? "ON (" + restoredCount + " restored)" : "OFF")
                + " | PassiveScanner: " + passiveStatus
                + " | PauseAI: " + (config.isPauseAiEnabled() ? "ON" : "OFF")
                + " | AutoScan: " + (config.isAutoScanEnabled() ? "ON" : "OFF"));

        // Async startup capability & circuit-breaker check (tidak memblokir initialize Burp)
        connectionTestExecutor.submit(() -> {
            AiHttpClient.HealthInfo health = httpClient.fetchHealth(config.getServerUrl());
            this.latestHealth = health;
            DashboardPanel dp = this.dashboardPanel;
            if (dp != null) {
                dp.updateServerHealth(health);
            }
            if (health.reachable()) {
                logInfo("Python Server /health OK | schema_version=" + health.schemaVersion()
                        + " | breaker=" + health.breakerState()
                        + " | auth=" + (health.authRequired() ? "ON" : "DEV_MODE"));
            }
        });
    }

    private String registerNativePassiveScanner(MontoyaApi montoyaApi) {
        try {
            BurpSuiteEdition edition = null;
            if (montoyaApi.burpSuite() != null && montoyaApi.burpSuite().version() != null) {
                edition = montoyaApi.burpSuite().version().edition();
            }
            if (edition == BurpSuiteEdition.COMMUNITY_EDITION) {
                return "COMMUNITY_FALLBACK (gunakan Auto-Scan Proxy + History)";
            }

            BurpAiPassiveScanCheck passiveCheck = new BurpAiPassiveScanCheck(
                    config,
                    httpClient,
                    analysisCache,
                    sessionContextTracker,
                    passiveIssueDeduplicator,
                    this::recordFinding,
                    this::logInfo,
                    msg -> api.logging().logToError("[BurpAI Pro] " + msg)
            );
            this.passiveScanRegistration = montoyaApi.scanner().registerPassiveScanCheck(
                    passiveCheck,
                    ScanCheckType.PER_REQUEST
            );
            return config.isPassiveScannerEnabled() ? "REGISTERED (PER_REQUEST)" : "REGISTERED (DISABLED_IN_SETTINGS)";
        } catch (Throwable t) {
            montoyaApi.logging().logToOutput(
                    "[BurpAI Pro] Native PassiveScanCheck tidak aktif pada edisi/versi Burp ini ("
                            + t.getClass().getSimpleName() + "). Auto-Scan Proxy & History tetap berfungsi penuh."
            );
            return "UNAVAILABLE";
        }
    }

    private String formatHistoryTabTitle() {
        int findings = findingStore.countNonClean();
        return findings > 0 ? "History (" + findings + ")" : "History";
    }

    private String formatInventoryTabTitle() {
        int count = apiSurfaceExtractor.size();
        return count > 0 ? "Inventory (" + count + ")" : "Inventory";
    }

    private String resolveProjectId(MontoyaApi montoyaApi) {
        try {
            if (montoyaApi.project() != null && montoyaApi.project().id() != null) {
                return montoyaApi.project().id();
            }
        } catch (Throwable ignored) {
        }
        return "default";
    }

    private String resolveProjectName(MontoyaApi montoyaApi) {
        try {
            if (montoyaApi.project() != null && montoyaApi.project().name() != null && !montoyaApi.project().name().isBlank()) {
                return montoyaApi.project().name();
            }
        } catch (Throwable ignored) {
        }
        return "BurpAI Project";
    }

    private void shutdownGracefully() {
        if (findingStore != null && findingStore.hasUnexportedFindings()) {
            api.logging().raiseInfoEvent(
                    "[BurpAI Pro] Peringatan: Ada " + findingStore.countNonClean()
                            + " temuan di History yang belum diekspor."
            );
        }
        DashboardPanel dp = this.dashboardPanel;
        if (dp != null) {
            SwingUtilities.invokeLater(dp::stopTimers);
        }
        if (passiveScanRegistration != null) {
            try {
                passiveScanRegistration.deregister();
            } catch (Throwable ignored) {
            }
            passiveScanRegistration = null;
        }
        if (passiveIssueDeduplicator != null) {
            passiveIssueDeduplicator.clear();
        }
        if (queueManager != null) {
            queueManager.close();
        }
        if (analysisCache != null) {
            analysisCache.close();
        }
        if (sessionContextTracker != null) {
            sessionContextTracker.clear();
        }
        if (apiSurfaceExtractor != null) {
            apiSurfaceExtractor.clear();
        }
        if (sessionAuthDetector != null) {
            sessionAuthDetector.clear();
        }
        synchronized (liveRequestLock) {
            liveRequestIndex.clear();
        }
        if (connectionTestExecutor != null && !connectionTestExecutor.isShutdown()) {
            connectionTestExecutor.shutdownNow();
        }
        if (httpClient != null) {
            httpClient.close();
        }
        logInfo("Extension unloaded — Queue, Cache, Virtual Threads & HttpClient ditutup bersih.");
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
        if (!config.isPauseAiEnabled()
                && config.isAutoScanEnabled()
                && req.toolSource().isFromTool(ToolType.PROXY)
                && !isStaticAsset(req.path())) {
            String rawRequest = req.toString();
            PayloadGuard.GuardResult guarded = PayloadGuard.guardRequest(rawRequest);
            if (guarded.skipped()) {
                return RequestToBeSentAction.continueWith(req);
            }

            String method = req.method();
            String url = req.url();
            String host = req.httpService() != null ? req.httpService().host() : "";
            String summary = method + " " + url;

            RequestFingerprinter.FingerprintResult fp = RequestFingerprinter.fromRawHttpRequest(
                    "AUTOSCAN", config.getModel(), guarded.text()
            );

            // Fast-path cache hit sebelum debounce/queue
            if (config.isCacheEnabled()) {
                AiHttpClient.AiResult cached = analysisCache.get(fp.sha256Hex());
                if (cached != null) {
                    logInfo("[AutoScan Cache HIT] " + summary + " (fp=" + fp.shortHex() + ")");
                    return RequestToBeSentAction.continueWith(req);
                }
            }

            HttpRequest liveReqCopy = req;
            queueManager.submitAutoScanDebounced(
                    fp.debounceKey(),
                    summary,
                    () -> runAutoScan(method, host, url, summary, fp, guarded.text(), liveReqCopy)
            );
        }
        return RequestToBeSentAction.continueWith(req);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
        if (resp.toolSource().isFromTool(ToolType.PROXY, ToolType.REPEATER)
                && resp.initiatingRequest() != null
                && !isStaticAsset(resp.initiatingRequest().path())) {
            String respCt = resp.headerValue("Content-Type");
            if (!PayloadGuard.isBinaryContentType(respCt)) {
                var initReq = resp.initiatingRequest();
                String host = initReq.httpService() != null ? initReq.httpService().host() : "";
                String method = initReq.method();
                String url = initReq.url();
                short statusCode = resp.statusCode();
                String reqRaw = initReq.toString();
                String respRaw = resp.toString();

                if (config.isContextAwareEnabled()) {
                    sessionContextTracker.recordTurn(host, method, url, statusCode, reqRaw, respRaw);
                }

                // Passive API Surface, OpenAPI/Swagger & GraphQL Inventory + Local 0ms Session/Auth ASVS V2/V3 Diagnostics off-thread
                HttpRequest liveInitReq = initReq;
                connectionTestExecutor.submit(() -> {
                    apiSurfaceExtractor.ingestHttpExchange(host, method, url, reqRaw, respRaw);
                    if (config.isSessionDiagnosticsEnabled()) {
                        processSessionAuthDiagnostics(host, method, url, statusCode, reqRaw, respRaw, liveInitReq);
                    }
                });
            }
        }
        return ResponseReceivedAction.continueWith(resp);
    }

    private void processSessionAuthDiagnostics(
            String host,
            String method,
            String url,
            int statusCode,
            String rawReq,
            String rawResp,
            HttpRequest liveRequest
    ) {
        List<SessionAuthDetector.AuthDiagnostic> diagnostics = SessionAuthDetector.inspectRawResponse(
                host, method, url, statusCode, rawResp
        );
        for (SessionAuthDetector.AuthDiagnostic diag : diagnostics) {
            if (!sessionAuthDetector.shouldRecord(diag)) {
                continue;
            }
            String fullRemediation = diag.serverRemediation()
                    + "\n\n[Burp Suite Session Handling]\n" + diag.burpSessionGuidance()
                    + "\n\n[OWASP ASVS Controls]\n" + diag.asvsSummary();
            FindingRecord rec = FindingRecord.create(
                    System.currentTimeMillis(),
                    diag.method(),
                    diag.host(),
                    diag.url(),
                    diag.normalizedPath(),
                    diag.risk(),
                    diag.confidence(),
                    config.getMinConfidenceThreshold(),
                    diag.title(),
                    diag.evidence() + " [" + diag.asvsSummary() + "]",
                    fullRemediation,
                    diag.burpSessionGuidance(),
                    "",
                    SessionAuthDetector.formatDetailedReport(diag.method() + " " + diag.url(), List.of(diag)),
                    rawReq,
                    rawResp,
                    false,
                    "LOCAL_ASVS",
                    "asvs-v2-v3-detector",
                    0L,
                    "local-asvs"
            );
            if (liveRequest != null) {
                synchronized (liveRequestLock) {
                    liveRequestIndex.put(rec.id(), liveRequest);
                }
            }
            findingStore.add(rec);
            logInfo("[Session/Auth " + diag.risk() + " | " + diag.asvsSummary() + "] "
                    + diag.title() + " @ " + diag.method() + " " + diag.url());

            if (diag.type() == SessionAuthDetector.SignalType.HTTP_401_UNAUTHORIZED
                    || diag.type() == SessionAuthDetector.SignalType.REDIRECT_TO_LOGIN
                    || diag.type() == SessionAuthDetector.SignalType.SESSION_COOKIE_EXPIRED) {
                api.logging().raiseInfoEvent(
                        "[BurpAI Pro Session] " + diag.title() + " @ " + diag.host() + diag.normalizedPath()
                                + " — cek tab History untuk panduan Burp Session Handling Rule / Macro."
                );
            }
        }
    }

    private void runAutoScan(
            String method,
            String host,
            String url,
            String requestSummary,
            RequestFingerprinter.FingerprintResult fp,
            String guardedRequest,
            HttpRequest liveRequest
    ) {
        List<SessionContextTracker.ContextTurn> history = config.isContextAwareEnabled()
                ? sessionContextTracker.getRecentTurns(host)
                : List.of();
        String paramHints = ParameterRiskAnalyzer.formatCompactHintsForAi(
                ParameterRiskAnalyzer.analyzeRawHttpRequest(guardedRequest)
        );
        AnalysisCache.LookupResult<AiHttpClient.AiResult> lookup = executeWithCache(
                fp, "/autoscan", "Quick Passive Security Scan", guardedRequest, history, paramHints, DEFAULT_WAITER_TIMEOUT_MS
        );

        AiHttpClient.AiResult result = lookup.value();
        if (!result.success()) {
            api.logging().logToError("[BurpAI AutoScan] Gagal (" + requestSummary + "): " + result.errorMessage());
            return;
        }

        FindingRecord saved = recordFinding(method, host, url, fp, result, guardedRequest, "", lookup.fromCache(), liveRequest);

        ConfidenceFilter.Evaluation eval = ConfidenceFilter.evaluate(
                result.risk(), result.confidence(), config.getMinConfidenceThreshold()
        );
        String cacheTag = lookup.coalesced() ? "COALESCED" : (lookup.fromCache() ? "CACHE_HIT" : "LIVE");
        if (!saved.isClean()) {
            String riskLabel = saved.downgradedToInfo()
                    ? "Info (↓" + saved.originalRisk() + ", Low Conf)"
                    : saved.risk();
            String confLabel = result.confidence() >= 0 ? result.confidence() + "%" : "N/A";
            String text = result.content();
            String preview = text.substring(0, Math.min(600, text.length()));
            logInfo(String.format(
                    "[AutoScan %s | %s | Conf: %s | fp=%s] %s (%dms)%n%s",
                    riskLabel, cacheTag, confLabel, fp.shortHex(), requestSummary, result.latencyMs(), preview
            ));
            if (!lookup.fromCache() && eval.eligibleAsBurpIssue()) {
                api.logging().raiseInfoEvent(
                        "[BurpAI Pro] Temuan pasif (" + saved.risk() + ", conf " + confLabel + ") pada " + requestSummary
                );
            }
        } else {
            logInfo("[AutoScan CLEAN | " + cacheTag + " | fp=" + fp.shortHex() + "] " + requestSummary + " (" + result.latencyMs() + "ms)");
        }
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        HttpRequestResponse selected = extractTargetRequestResponse(event);
        if (selected == null) {
            return List.of();
        }

        JMenu menu = new JMenu("BurpAI Pro");

        JMenuItem analyzeReqItem = new JMenuItem("1. Passive Analyze Request (AI)");
        analyzeReqItem.addActionListener(e -> {
            if (selected.request() == null) {
                showResult("BurpAI Pro", "Request tidak tersedia pada item yang dipilih.");
                return;
            }
            PayloadGuard.GuardResult guarded = PayloadGuard.guardRequest(selected.request().toString());
            if (guarded.skipped()) {
                showResult("BurpAI Pro (Skipped)", "Request dilewati oleh PayloadGuard: " + guarded.reason());
                return;
            }
            String method = selected.request().method();
            String url = selected.request().url();
            String host = selected.httpService() != null ? selected.httpService().host() : "";
            RequestFingerprinter.FingerprintResult fp = RequestFingerprinter.fromRawHttpRequest(
                    "ANALYZE", config.getModel(), guarded.text()
            );
            runManualTask(
                    "BurpAI Passive Analyze — " + method + " " + url,
                    method, host, url, fp,
                    "/analyze", "Analisis keamanan pasif HTTP request ini",
                    guarded.text(), guarded.text(), "", selected.request()
            );
        });

        JMenuItem remediationItem = new JMenuItem("2. Hardening & Fix Checklist (AI)");
        remediationItem.addActionListener(e -> {
            StringBuilder context = new StringBuilder();
            String reqText = "";
            String respText = "";
            if (selected.request() != null) {
                PayloadGuard.GuardResult reqGuard = PayloadGuard.guardRequest(selected.request().toString());
                if (!reqGuard.skipped()) {
                    reqText = reqGuard.text();
                    context.append("=== REQUEST ===\n").append(reqText).append("\n\n");
                }
            }
            if (selected.response() != null) {
                PayloadGuard.GuardResult respGuard = PayloadGuard.guardResponse(selected.response().toString());
                if (!respGuard.skipped()) {
                    respText = respGuard.text();
                    context.append("=== RESPONSE ===\n").append(respText);
                }
            }
            if (context.isEmpty()) {
                showResult("BurpAI Pro (Skipped)", "Payload kosong atau binary (dilewati oleh PayloadGuard).");
                return;
            }
            String method = selected.request() != null ? selected.request().method() : "HTTP";
            String url = selected.request() != null ? selected.request().url() : "(response)";
            String host = selected.httpService() != null ? selected.httpService().host() : "";
            RequestFingerprinter.FingerprintResult fp = RequestFingerprinter.fromRawHttpRequest(
                    "REMEDIATION", config.getModel(), reqText.isEmpty() ? context.toString() : reqText
            );
            runManualTask(
                    "BurpAI Hardening & Remediation",
                    method, host, url, fp,
                    "/remediation", "Checklist hardening & rekomendasi perbaikan",
                    context.toString(), reqText, respText, selected.request()
            );
        });

        JMenuItem explainRespItem = new JMenuItem("3. Explain & Review Response (AI)");
        explainRespItem.addActionListener(e -> {
            if (selected.response() == null) {
                showResult("BurpAI Pro", "Response belum tersedia untuk request ini.");
                return;
            }
            PayloadGuard.GuardResult respGuard = PayloadGuard.guardResponse(selected.response().toString());
            if (respGuard.skipped()) {
                showResult("BurpAI Pro (Skipped)", "Response dilewati oleh PayloadGuard: " + respGuard.reason());
                return;
            }
            String method = selected.request() != null ? selected.request().method() : "HTTP";
            String url = selected.request() != null ? selected.request().url() : "(response)";
            String host = selected.httpService() != null ? selected.httpService().host() : "";
            String reqSnapshot = selected.request() != null ? selected.request().toString() : "";
            String baseForFp = !reqSnapshot.isEmpty()
                    ? reqSnapshot
                    : "GET /response HTTP/1.1\r\nHost: local\r\n\r\n" + respGuard.text().substring(0, Math.min(1024, respGuard.text().length()));
            RequestFingerprinter.FingerprintResult fp = RequestFingerprinter.fromRawHttpRequest(
                    "EXPLAIN_RESPONSE", config.getModel(), baseForFp
            );
            runManualTask(
                    "BurpAI Response Review",
                    method, host, url, fp,
                    "/analyze", "Jelaskan HTTP response ini dan identifikasi kelemahan header/konfigurasi",
                    respGuard.text(), reqSnapshot, respGuard.text(), selected.request()
            );
        });

        JMenuItem paramProfileItem = new JMenuItem("4. Parameter Risk Profile & Validation Guide (Local 0ms)");
        paramProfileItem.addActionListener(e -> {
            if (selected.request() == null) {
                showResult("BurpAI Pro", "Request tidak tersedia pada item yang dipilih.");
                return;
            }
            String reqStr = selected.request().toString();
            String label = selected.request().method() + " " + selected.request().url();
            List<ParameterRiskAnalyzer.ParameterFinding> findings = ParameterRiskAnalyzer.analyzeRawHttpRequest(reqStr);
            showResult("BurpAI Parameter Risk Profile — " + label,
                    ParameterRiskAnalyzer.formatDetailedReport(label, findings));
        });

        JMenuItem sessionDiagItem = new JMenuItem("5. Session & Auth Diagnostics (ASVS V2/V3 — Local 0ms)");
        sessionDiagItem.addActionListener(e -> {
            if (selected.response() == null) {
                showResult("BurpAI Pro", "Response belum tersedia untuk item yang dipilih.");
                return;
            }
            String method = selected.request() != null ? selected.request().method() : "HTTP";
            String url = selected.request() != null ? selected.request().url() : "(response)";
            String host = selected.httpService() != null ? selected.httpService().host() : "";
            int status = selected.response().statusCode();
            List<SessionAuthDetector.AuthDiagnostic> diagnostics = SessionAuthDetector.inspectRawResponse(
                    host, method, url, status, selected.response().toString()
            );
            showResult("BurpAI Session & Auth Diagnostics — " + method + " " + url,
                    SessionAuthDetector.formatDetailedReport(method + " " + url + " (HTTP " + status + ")", diagnostics));
        });

        menu.add(analyzeReqItem);
        menu.add(remediationItem);
        menu.add(explainRespItem);
        menu.addSeparator();
        menu.add(paramProfileItem);
        menu.add(sessionDiagItem);
        return List.of(menu);
    }

    private void runManualTask(
            String dialogTitle,
            String method,
            String host,
            String url,
            RequestFingerprinter.FingerprintResult fp,
            String endpoint,
            String prompt,
            String guardedContext,
            String rawReqSnapshot,
            String rawRespSnapshot,
            HttpRequest liveRequest
    ) {
        if (config.isPauseAiEnabled()) {
            showResult("BurpAI Pro (Paused)", "Mode PAUSE AI sedang aktif. Matikan checkbox 'Pause AI' di tab BurpAI Pro > Settings untuk menjalankan analisis.");
            return;
        }
        boolean useThinking = BurpAiConfig.MODE_NVIDIA.equals(config.getMode()) && config.isNvidiaThinkingEnabled();
        long waiterTimeoutMs = useThinking ? THINKING_WAITER_TIMEOUT_MS : DEFAULT_WAITER_TIMEOUT_MS;

        logInfo("Mengantrekan (Prioritas MANUAL | fp=" + fp.shortHex() + ") ke " + endpoint
                + " (mode=" + config.getMode() + ", model=" + config.getModel() + ")...");
        queueManager.submitManual(dialogTitle, () -> {
            List<SessionContextTracker.ContextTurn> history = config.isContextAwareEnabled()
                    ? sessionContextTracker.getRecentTurns(host)
                    : List.of();
            String paramHints = !rawReqSnapshot.isBlank()
                    ? ParameterRiskAnalyzer.formatCompactHintsForAi(ParameterRiskAnalyzer.analyzeRawHttpRequest(rawReqSnapshot))
                    : "";
            AnalysisCache.LookupResult<AiHttpClient.AiResult> lookup = executeWithCache(
                    fp, endpoint, prompt, guardedContext, history, paramHints, waiterTimeoutMs
            );
            AiHttpClient.AiResult result = lookup.value();
            if (result.success()) {
                FindingRecord saved = recordFinding(method, host, url, fp, result, rawReqSnapshot, rawRespSnapshot, lookup.fromCache(), liveRequest);

                String cacheTag = lookup.coalesced() ? "COALESCED" : (lookup.fromCache() ? "HIT (0ms)" : "MISS");
                logInfo("Selesai " + endpoint + " | Cache: " + cacheTag + " | fp=" + fp.shortHex()
                        + " | latency=" + result.latencyMs() + "ms (risk=" + saved.risk() + ").");
                String metaRisk = saved.downgradedToInfo()
                        ? "Info (↓" + saved.originalRisk() + ", Low Confidence <" + config.getMinConfidenceThreshold() + "%)"
                        : saved.risk();
                String metaConf = result.confidence() >= 0 ? result.confidence() + "%" : "-";
                String body = String.format(
                        "[Provider: %s | Model: %s | Cache: %s | FP: %s | Risk: %s | Confidence: %s | Latency: %dms]%n%n%s",
                        config.getMode(),
                        config.getModel(),
                        cacheTag,
                        fp.shortHex(),
                        metaRisk,
                        metaConf,
                        result.latencyMs(),
                        result.content()
                );
                showResult(dialogTitle, body);
            } else {
                api.logging().logToError("[BurpAI Pro] Error " + endpoint + ": " + result.errorMessage());
                showResult(dialogTitle + " (Error)", "Gagal menghubungi AI Server:\n" + result.errorMessage()
                        + "\n\nPastikan server Python berjalan dan cek koneksi di tab BurpAI Pro > Settings.");
            }
        });
    }

    private FindingRecord recordFinding(
            String method,
            String host,
            String url,
            RequestFingerprinter.FingerprintResult fp,
            AiHttpClient.AiResult result,
            String rawReq,
            String rawResp,
            boolean fromCache,
            HttpRequest liveRequest
    ) {
        FindingRecord rec = FindingRecord.create(
                System.currentTimeMillis(),
                method,
                host,
                url,
                fp.normalizedPath(),
                result.risk(),
                result.confidence(),
                config.getMinConfidenceThreshold(),
                result.vuln(),
                result.evidence(),
                result.remediation(),
                result.verification(),
                result.reasoning(),
                result.content(),
                rawReq,
                rawResp,
                fromCache,
                config.getMode(),
                config.getModel(),
                result.latencyMs(),
                fp.shortHex()
        );
        if (liveRequest != null) {
            synchronized (liveRequestLock) {
                liveRequestIndex.put(rec.id(), liveRequest);
            }
        }
        findingStore.add(rec);
        return rec;
    }

    private AnalysisCache.LookupResult<AiHttpClient.AiResult> executeWithCache(
            RequestFingerprinter.FingerprintResult fp,
            String endpoint,
            String prompt,
            String guardedContext,
            List<SessionContextTracker.ContextTurn> historyContext,
            String parameterHints,
            long waiterTimeoutMs
    ) {
        if (!config.isCacheEnabled()) {
            AiHttpClient.AiResult direct = httpClient.sendAnalysis(
                    config, endpoint, prompt, guardedContext, fp.shortHex(), historyContext, parameterHints
            );
            return new AnalysisCache.LookupResult<>(direct, false, false);
        }
        try {
            return analysisCache.getOrCompute(
                    fp.sha256Hex(),
                    fp.normalizedPath(),
                    () -> httpClient.sendAnalysis(
                            config, endpoint, prompt, guardedContext, fp.shortHex(), historyContext, parameterHints
                    ),
                    waiterTimeoutMs
            );
        } catch (CompletionException ce) {
            Throwable cause = ce.getCause() != null ? ce.getCause() : ce;
            AiHttpClient.AiResult err = AiHttpClient.errorResult(
                    0,
                    "Cache single-flight waiter timeout/error: " + cause.getClass().getSimpleName()
                            + (cause.getMessage() != null ? " — " + cause.getMessage() : ""),
                    0
            );
            return new AnalysisCache.LookupResult<>(err, false, false);
        }
    }

    private HttpRequestResponse extractTargetRequestResponse(ContextMenuEvent event) {
        if (event.messageEditorRequestResponse().isPresent()) {
            return event.messageEditorRequestResponse().get().requestResponse();
        }
        List<HttpRequestResponse> selectedList = event.selectedRequestResponses();
        return (selectedList != null && !selectedList.isEmpty()) ? selectedList.get(0) : null;
    }

    private void showResult(String title, String body) {
        SwingUtilities.invokeLater(() -> {
            JTextArea textArea = new JTextArea(body, 24, 88);
            textArea.setEditable(false);
            textArea.setLineWrap(true);
            textArea.setWrapStyleWord(true);
            textArea.setCaretPosition(0);

            JScrollPane scrollPane = new JScrollPane(textArea);
            api.userInterface().applyThemeToComponent(scrollPane);
            JOptionPane.showMessageDialog(null, scrollPane, title, JOptionPane.INFORMATION_MESSAGE);
        });
    }

    private void logInfo(String message) {
        if (config != null && config.isLoggingEnabled()) {
            api.logging().logToOutput("[BurpAI Pro] " + Sanitizer.sanitizeHttpText(message));
        }
    }

    private static String stripQuery(String url) {
        if (url == null) {
            return "";
        }
        int qIdx = url.indexOf('?');
        return qIdx >= 0 ? url.substring(0, qIdx) : url;
    }

    private static boolean isStaticAsset(String path) {
        if (path == null || path.isEmpty()) {
            return false;
        }
        String cleanPath = stripQuery(path).toLowerCase(Locale.ROOT);
        for (String ext : STATIC_EXTENSIONS) {
            if (cleanPath.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }
}
