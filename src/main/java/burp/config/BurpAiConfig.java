package burp.config;

import burp.api.montoya.persistence.Preferences;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

/**
 * Thread-safe configuration holder for BurpAI Pro v2.1.1.
 * Generates & persists a 32-byte server auth token (synced to ~/.burpai-pro/server.token)
 * so localhost Python server automatically enforces X-BurpAI-Token.
 */
public final class BurpAiConfig {
    public static final int SCHEMA_VERSION = 2;

    public static final String MODE_OPENAI = "OPENAI";
    public static final String MODE_NVIDIA = "NVIDIA_NIM";
    public static final String MODE_OLLAMA = "OLLAMA";
    public static final String MODE_COMPAT = "OPENAI_COMPATIBLE";

    public static final String DEFAULT_SERVER_URL = "http://127.0.0.1:5000";
    public static final String DEFAULT_MODE = MODE_NVIDIA;
    public static final String DEFAULT_OPENAI_MODEL = "gpt-5-mini";
    public static final String DEFAULT_NVIDIA_BASE_URL = "https://integrate.api.nvidia.com/v1";
    public static final String DEFAULT_NVIDIA_MODEL = "nvidia/nemotron-3-ultra-550b-a55b";
    public static final String DEFAULT_OLLAMA_MODEL = "qwen3";
    public static final String DEFAULT_COMPAT_BASE_URL = "https://openrouter.ai/api/v1";
    public static final String DEFAULT_COMPAT_MODEL = "google/gemini-2.5-flash";

    private static final String PREF_SERVER_URL = "burpai.serverUrl";
    private static final String PREF_SERVER_TOKEN = "burpai.serverToken";
    private static final String PREF_MODE = "burpai.mode";
    private static final String PREF_MODEL = "burpai.model";
    private static final String PREF_CUSTOM_BASE_URL = "burpai.customBaseUrl";
    private static final String PREF_NVIDIA_THINKING = "burpai.nvidiaThinking";
    private static final String PREF_AUTO_SCAN = "burpai.autoScan";
    private static final String PREF_LOGGING = "burpai.logging";
    private static final String PREF_CACHE_ENABLED = "burpai.cacheEnabled";
    private static final String PREF_PERSIST_FINDINGS = "burpai.persistFindings";
    private static final String PREF_PAUSE_AI = "burpai.pauseAi";
    private static final String PREF_CONTEXT_AWARE = "burpai.contextAware";
    private static final String PREF_MIN_CONFIDENCE = "burpai.minConfidenceThreshold";
    private static final String PREF_PASSIVE_SCANNER = "burpai.passiveScanner";
    private static final String PREF_SESSION_DIAGNOSTICS = "burpai.sessionDiagnostics";
    private static final String PREF_OHBROW_PATH = "burpai.ohbrowPath";
    private static final String PREF_BURP_PROXY_URL = "burpai.burpProxyUrl";
    private static final String PREF_OHBROW_START_URL = "burpai.ohbrowStartUrl";
    private static final String PREF_OHBROW_DEVICE = "burpai.ohbrowDevice";
    private static final String PREF_OHBROW_STRICT_TLS = "burpai.ohbrowStrictTls";

    private volatile String serverUrl = DEFAULT_SERVER_URL;
    private volatile String serverToken = "";
    private volatile String mode = DEFAULT_MODE;
    private volatile String model = DEFAULT_NVIDIA_MODEL;
    private volatile String customBaseUrl = DEFAULT_COMPAT_BASE_URL;
    private volatile boolean nvidiaThinkingEnabled = false;
    private volatile String apiKey = ""; // Memory-only; never written to disk in plaintext
    private volatile boolean autoScanEnabled = false;
    private volatile boolean loggingEnabled = true;
    private volatile boolean cacheEnabled = true;
    private volatile boolean persistFindingsEnabled = false; // Default OFF
    private volatile boolean pauseAiEnabled = false;
    private volatile boolean contextAwareEnabled = true; // Default ON (2 prev req/resp per host)
    private volatile int minConfidenceThreshold = 60; // Default 60% (di bawah 60% -> Info saja)
    private volatile boolean passiveScannerEnabled = true; // Default ON (Burp Pro PassiveScanCheck)
    private volatile boolean sessionDiagnosticsEnabled = true; // Default ON (Local 0ms ASVS V2/V3)
    private volatile String ohbrowExePath = ""; // Kosong = auto-detect ohbrow.exe
    private volatile String burpProxyUrl = "http://127.0.0.1:8080";
    private volatile String ohbrowStartUrl = "http://127.0.0.1:8088";
    private volatile String ohbrowDevice = "desktop";
    private volatile boolean ohbrowStrictTls = true; // Default ON (--burp-strict: Strict TLS + DoH untuk Bug Bounty)

    public static Path defaultServerTokenPath() {
        return Path.of(System.getProperty("user.home"), ".burpai-pro", "server.token");
    }

    public static String generateRandomTokenHex() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        StringBuilder sb = new StringBuilder(64);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    public void loadFromPreferences(Preferences prefs) {
        if (prefs != null) {
            String savedUrl = prefs.getString(PREF_SERVER_URL);
            if (savedUrl != null && !savedUrl.isBlank()) {
                this.serverUrl = normalizeHttpUrl(savedUrl, DEFAULT_SERVER_URL);
            }

            String savedToken = prefs.getString(PREF_SERVER_TOKEN);
            if (savedToken != null && !savedToken.isBlank()) {
                this.serverToken = savedToken.trim();
            }

            String savedMode = prefs.getString(PREF_MODE);
            if (savedMode != null && !savedMode.isBlank()) {
                setMode(savedMode);
            }

            String savedModel = prefs.getString(PREF_MODEL);
            if (savedModel != null && !savedModel.isBlank()) {
                this.model = savedModel.trim();
            }

            String savedCustomBaseUrl = prefs.getString(PREF_CUSTOM_BASE_URL);
            if (savedCustomBaseUrl != null && !savedCustomBaseUrl.isBlank()) {
                this.customBaseUrl = normalizeHttpUrl(savedCustomBaseUrl, DEFAULT_COMPAT_BASE_URL);
            }

            String savedThinking = prefs.getString(PREF_NVIDIA_THINKING);
            if (savedThinking != null) {
                this.nvidiaThinkingEnabled = Boolean.parseBoolean(savedThinking);
            }

            String savedAutoScan = prefs.getString(PREF_AUTO_SCAN);
            if (savedAutoScan != null) {
                this.autoScanEnabled = Boolean.parseBoolean(savedAutoScan);
            }

            String savedLogging = prefs.getString(PREF_LOGGING);
            if (savedLogging != null) {
                this.loggingEnabled = Boolean.parseBoolean(savedLogging);
            }

            String savedCache = prefs.getString(PREF_CACHE_ENABLED);
            if (savedCache != null) {
                this.cacheEnabled = Boolean.parseBoolean(savedCache);
            }

            String savedPersist = prefs.getString(PREF_PERSIST_FINDINGS);
            if (savedPersist != null) {
                this.persistFindingsEnabled = Boolean.parseBoolean(savedPersist);
            }

            String savedPause = prefs.getString(PREF_PAUSE_AI);
            if (savedPause != null) {
                this.pauseAiEnabled = Boolean.parseBoolean(savedPause);
            }

            String savedContextAware = prefs.getString(PREF_CONTEXT_AWARE);
            if (savedContextAware != null) {
                this.contextAwareEnabled = Boolean.parseBoolean(savedContextAware);
            }

            String savedMinConf = prefs.getString(PREF_MIN_CONFIDENCE);
            if (savedMinConf != null && !savedMinConf.isBlank()) {
                try {
                    setMinConfidenceThreshold(Integer.parseInt(savedMinConf.trim()));
                } catch (NumberFormatException ignored) {
                }
            }

            String savedPassiveScanner = prefs.getString(PREF_PASSIVE_SCANNER);
            if (savedPassiveScanner != null) {
                this.passiveScannerEnabled = Boolean.parseBoolean(savedPassiveScanner);
            }

            String savedSessionDiag = prefs.getString(PREF_SESSION_DIAGNOSTICS);
            if (savedSessionDiag != null) {
                this.sessionDiagnosticsEnabled = Boolean.parseBoolean(savedSessionDiag);
            }

            String savedOhbrowPath = prefs.getString(PREF_OHBROW_PATH);
            if (savedOhbrowPath != null) {
                this.ohbrowExePath = savedOhbrowPath.trim();
            }

            String savedBurpProxy = prefs.getString(PREF_BURP_PROXY_URL);
            if (savedBurpProxy != null && !savedBurpProxy.isBlank()) {
                this.burpProxyUrl = normalizeHttpUrl(savedBurpProxy, "http://127.0.0.1:8080");
            }

            String savedOhbrowStart = prefs.getString(PREF_OHBROW_START_URL);
            if (savedOhbrowStart != null && !savedOhbrowStart.isBlank()) {
                this.ohbrowStartUrl = normalizeHttpUrl(savedOhbrowStart, "http://127.0.0.1:8088");
            }

            String savedOhbrowDevice = prefs.getString(PREF_OHBROW_DEVICE);
            if (savedOhbrowDevice != null && !savedOhbrowDevice.isBlank()) {
                this.ohbrowDevice = savedOhbrowDevice.trim();
            }

            String savedOhbrowStrict = prefs.getString(PREF_OHBROW_STRICT_TLS);
            if (savedOhbrowStrict != null) {
                this.ohbrowStrictTls = Boolean.parseBoolean(savedOhbrowStrict);
            }
        }

        ensureServerTokenInitialized(prefs);
    }

    public void ensureServerTokenInitialized(Preferences prefs) {
        if (this.serverToken == null || this.serverToken.isBlank()) {
            Path tokenFile = defaultServerTokenPath();
            if (Files.exists(tokenFile)) {
                try {
                    String existing = Files.readString(tokenFile, StandardCharsets.UTF_8).trim();
                    if (!existing.isBlank()) {
                        this.serverToken = existing;
                    }
                } catch (IOException ignored) {
                }
            }
            if (this.serverToken == null || this.serverToken.isBlank()) {
                this.serverToken = generateRandomTokenHex();
            }
            if (prefs != null) {
                prefs.setString(PREF_SERVER_TOKEN, this.serverToken);
            }
        }
        syncTokenFileQuietly(this.serverToken);
    }

    private static void syncTokenFileQuietly(String token) {
        if (token == null || token.isBlank()) {
            return;
        }
        try {
            Path tokenFile = defaultServerTokenPath();
            Path parent = tokenFile.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.writeString(tokenFile, token, StandardCharsets.UTF_8);
        } catch (IOException ignored) {
        }
    }

    public void saveToPreferences(Preferences prefs) {
        if (prefs == null) {
            return;
        }
        prefs.setString(PREF_SERVER_URL, serverUrl);
        if (serverToken != null && !serverToken.isBlank()) {
            prefs.setString(PREF_SERVER_TOKEN, serverToken);
            syncTokenFileQuietly(serverToken);
        }
        prefs.setString(PREF_MODE, mode);
        prefs.setString(PREF_MODEL, model);
        prefs.setString(PREF_CUSTOM_BASE_URL, customBaseUrl);
        prefs.setString(PREF_NVIDIA_THINKING, String.valueOf(nvidiaThinkingEnabled));
        prefs.setString(PREF_AUTO_SCAN, String.valueOf(autoScanEnabled));
        prefs.setString(PREF_LOGGING, String.valueOf(loggingEnabled));
        prefs.setString(PREF_CACHE_ENABLED, String.valueOf(cacheEnabled));
        prefs.setString(PREF_PERSIST_FINDINGS, String.valueOf(persistFindingsEnabled));
        prefs.setString(PREF_PAUSE_AI, String.valueOf(pauseAiEnabled));
        prefs.setString(PREF_CONTEXT_AWARE, String.valueOf(contextAwareEnabled));
        prefs.setString(PREF_MIN_CONFIDENCE, String.valueOf(minConfidenceThreshold));
        prefs.setString(PREF_PASSIVE_SCANNER, String.valueOf(passiveScannerEnabled));
        prefs.setString(PREF_SESSION_DIAGNOSTICS, String.valueOf(sessionDiagnosticsEnabled));
        prefs.setString(PREF_OHBROW_PATH, ohbrowExePath);
        prefs.setString(PREF_BURP_PROXY_URL, burpProxyUrl);
        prefs.setString(PREF_OHBROW_START_URL, ohbrowStartUrl);
        prefs.setString(PREF_OHBROW_DEVICE, ohbrowDevice);
        prefs.setString(PREF_OHBROW_STRICT_TLS, String.valueOf(ohbrowStrictTls));
    }

    public static String normalizeServerUrl(String url) {
        return normalizeHttpUrl(url, DEFAULT_SERVER_URL);
    }

    public static String normalizeHttpUrl(String url, String fallback) {
        if (url == null || url.isBlank()) {
            return fallback;
        }
        String trimmed = url.trim();
        if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
            trimmed = "http://" + trimmed;
        }
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    public String getServerUrl() { return serverUrl; }
    public void setServerUrl(String serverUrl) { this.serverUrl = normalizeHttpUrl(serverUrl, DEFAULT_SERVER_URL); }
    public String getServerToken() { return serverToken; }
    public void setServerToken(String serverToken) { this.serverToken = serverToken == null ? "" : serverToken.trim(); }
    public String getMode() { return mode; }
    public void setMode(String mode) {
        if (MODE_NVIDIA.equalsIgnoreCase(mode)) this.mode = MODE_NVIDIA;
        else if (MODE_OLLAMA.equalsIgnoreCase(mode)) this.mode = MODE_OLLAMA;
        else if (MODE_COMPAT.equalsIgnoreCase(mode)) this.mode = MODE_COMPAT;
        else this.mode = MODE_OPENAI;
    }
    public String getModel() { return model; }
    public void setModel(String model) { if (model != null && !model.isBlank()) this.model = model.trim(); }
    public String getCustomBaseUrl() { return customBaseUrl; }
    public void setCustomBaseUrl(String customBaseUrl) { this.customBaseUrl = normalizeHttpUrl(customBaseUrl, DEFAULT_COMPAT_BASE_URL); }
    public boolean isNvidiaThinkingEnabled() { return nvidiaThinkingEnabled; }
    public void setNvidiaThinkingEnabled(boolean nvidiaThinkingEnabled) { this.nvidiaThinkingEnabled = nvidiaThinkingEnabled; }
    public String getApiKey() { return apiKey; }
    public void setApiKey(String apiKey) { this.apiKey = apiKey == null ? "" : apiKey.trim(); }
    public boolean isAutoScanEnabled() { return autoScanEnabled; }
    public void setAutoScanEnabled(boolean autoScanEnabled) { this.autoScanEnabled = autoScanEnabled; }
    public boolean isLoggingEnabled() { return loggingEnabled; }
    public void setLoggingEnabled(boolean loggingEnabled) { this.loggingEnabled = loggingEnabled; }
    public boolean isCacheEnabled() { return cacheEnabled; }
    public void setCacheEnabled(boolean cacheEnabled) { this.cacheEnabled = cacheEnabled; }
    public boolean isPersistFindingsEnabled() { return persistFindingsEnabled; }
    public void setPersistFindingsEnabled(boolean persistFindingsEnabled) { this.persistFindingsEnabled = persistFindingsEnabled; }
    public boolean isPauseAiEnabled() { return pauseAiEnabled; }
    public void setPauseAiEnabled(boolean pauseAiEnabled) { this.pauseAiEnabled = pauseAiEnabled; }
    public boolean isContextAwareEnabled() { return contextAwareEnabled; }
    public void setContextAwareEnabled(boolean contextAwareEnabled) { this.contextAwareEnabled = contextAwareEnabled; }
    public int getMinConfidenceThreshold() { return minConfidenceThreshold; }
    public void setMinConfidenceThreshold(int threshold) { this.minConfidenceThreshold = Math.max(0, Math.min(100, threshold)); }
    public boolean isPassiveScannerEnabled() { return passiveScannerEnabled; }
    public void setPassiveScannerEnabled(boolean passiveScannerEnabled) { this.passiveScannerEnabled = passiveScannerEnabled; }
    public boolean isSessionDiagnosticsEnabled() { return sessionDiagnosticsEnabled; }
    public void setSessionDiagnosticsEnabled(boolean sessionDiagnosticsEnabled) { this.sessionDiagnosticsEnabled = sessionDiagnosticsEnabled; }
    public String getOhbrowExePath() { return ohbrowExePath; }
    public void setOhbrowExePath(String ohbrowExePath) { this.ohbrowExePath = ohbrowExePath == null ? "" : ohbrowExePath.trim(); }
    public String getBurpProxyUrl() { return burpProxyUrl; }
    public void setBurpProxyUrl(String burpProxyUrl) { this.burpProxyUrl = normalizeHttpUrl(burpProxyUrl, "http://127.0.0.1:8080"); }
    public String getOhbrowStartUrl() { return ohbrowStartUrl; }
    public void setOhbrowStartUrl(String ohbrowStartUrl) { this.ohbrowStartUrl = normalizeHttpUrl(ohbrowStartUrl, "http://127.0.0.1:8088"); }
    public String getOhbrowDevice() { return ohbrowDevice; }
    public void setOhbrowDevice(String ohbrowDevice) {
        if (ohbrowDevice != null && !ohbrowDevice.isBlank()) this.ohbrowDevice = ohbrowDevice.trim();
    }
    public boolean isOhbrowStrictTls() { return ohbrowStrictTls; }
    public void setOhbrowStrictTls(boolean ohbrowStrictTls) { this.ohbrowStrictTls = ohbrowStrictTls; }
}
