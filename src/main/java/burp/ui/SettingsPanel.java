package burp.ui;

import burp.api.montoya.MontoyaApi;
import burp.client.AiHttpClient;
import burp.config.BurpAiConfig;
import burp.core.AnalysisCache;
import burp.core.OhbrowLauncher;
import burp.core.RequestQueueManager;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.io.File;
import java.util.concurrent.ExecutorService;

/**
 * Settings Tab UI for BurpAI Pro v2.1 (NVIDIA NIM + Live Queue & Cache Monitor).
 */
public final class SettingsPanel extends JPanel {
    private static final String[] NVIDIA_MODELS = {
            "nvidia/nemotron-3-ultra-550b-a55b",
            "nvidia/llama-3.3-nemotron-super-49b-v1.5",
            "qwen/qwen3-235b-a22b",
            "deepseek-ai/deepseek-r1",
            "meta/llama-3.3-70b-instruct"
    };
    private static final String[] OPENAI_MODELS = {
            "gpt-5-mini",
            "gpt-5-nano",
            "gpt-4.1-mini",
            "gpt-5"
    };
    private static final String[] OLLAMA_MODELS = {
            "qwen3",
            "qwen3-coder",
            "gemma3",
            "llama3.3",
            "gpt-oss:20b"
    };
    private static final String[] COMPAT_MODELS = {
            "google/gemini-2.5-flash",
            "gemini-2.5-flash",
            "anthropic/claude-sonnet-4",
            "local-model"
    };

    private final MontoyaApi api;
    private final BurpAiConfig config;
    private final AiHttpClient httpClient;
    private final RequestQueueManager queueManager;
    private final AnalysisCache<AiHttpClient.AiResult> analysisCache;
    private final ExecutorService testExecutor;
    private final Runnable onSettingsSaved;
    private final Runnable onCacheCleared;

    private final JTextField serverUrlField;
    private final JComboBox<String> modeCombo;
    private final JTextField customBaseUrlField;
    private final JComboBox<String> modelCombo;
    private final JPasswordField apiKeyField;
    private final JToggleButton showKeyBtn;
    private final JCheckBox nvidiaThinkingCheck;
    private final JCheckBox cacheEnabledCheck;
    private final JCheckBox contextAwareCheck;
    private final JSpinner minConfidenceSpinner;
    private final JCheckBox persistFindingsCheck;
    private final JCheckBox pauseAiCheck;
    private final JCheckBox autoScanCheck;
    private final JCheckBox passiveScannerCheck;
    private final JCheckBox sessionDiagnosticsCheck;
    private final JCheckBox loggingCheck;
    private final JTextField ohbrowPathField;
    private final JTextField burpProxyField;
    private final JTextField ohbrowStartUrlField;
    private final JComboBox<String> ohbrowDeviceCombo;
    private final JCheckBox ohbrowStrictTlsCheck;
    private final JButton saveBtn;
    private final JButton testBtn;
    private final JButton launchOhbrowBtn;
    private final JButton copyTokenBtn;
    private final JButton clearQueueBtn;
    private final JButton clearCacheBtn;
    private final JButton resetBtn;
    private final JLabel statusLabel;
    private final JLabel queueStatsLabel;
    private final JLabel cacheStatsLabel;

    public SettingsPanel(
            MontoyaApi api,
            BurpAiConfig config,
            AiHttpClient httpClient,
            RequestQueueManager queueManager,
            AnalysisCache<AiHttpClient.AiResult> analysisCache,
            ExecutorService testExecutor,
            Runnable onSettingsSaved,
            Runnable onCacheCleared
    ) {
        this.api = api;
        this.config = config;
        this.httpClient = httpClient;
        this.queueManager = queueManager;
        this.analysisCache = analysisCache;
        this.testExecutor = testExecutor;
        this.onSettingsSaved = onSettingsSaved;
        this.onCacheCleared = onCacheCleared;

        setLayout(new BorderLayout(12, 12));
        setBorder(new EmptyBorder(16, 18, 16, 18));

        JPanel headerPanel = new JPanel(new BorderLayout(4, 4));
        JLabel title = new JLabel("BurpAI Pro v2.1 — Settings (NVIDIA NIM + Queue + Cache)");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 18f));
        JLabel subtitle = new JLabel(
                "Java 21 + Montoya 2026.7 | Max 3 Paralel | Debounce 500ms | Role-Aware SHA-256 Cache (60m / 5m Volatil)"
        );
        headerPanel.add(title, BorderLayout.NORTH);
        headerPanel.add(subtitle, BorderLayout.SOUTH);
        add(headerPanel, BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 6, 6, 6);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;

        int row = 0;

        serverUrlField = new JTextField(config.getServerUrl(), 38);
        addFormRow(form, gbc, row++, "Python Server URL:", serverUrlField,
                "Default: http://127.0.0.1:5000 (uvicorn python.server:app --host 127.0.0.1 --port 5000)");

        modeCombo = new JComboBox<>(new String[]{
                BurpAiConfig.MODE_NVIDIA,
                BurpAiConfig.MODE_OPENAI,
                BurpAiConfig.MODE_OLLAMA,
                BurpAiConfig.MODE_COMPAT
        });
        modeCombo.setSelectedItem(config.getMode());
        addFormRow(form, gbc, row++, "AI Provider:", modeCombo,
                "NVIDIA_NIM (integrate.api.nvidia.com), OPENAI (Responses API), OLLAMA (lokal), atau OPENAI_COMPATIBLE.");

        customBaseUrlField = new JTextField(resolveDisplayedBaseUrl(config.getMode()), 38);
        addFormRow(form, gbc, row++, "Provider Base URL:", customBaseUrlField,
                "NVIDIA_NIM otomatis pakai https://integrate.api.nvidia.com/v1. Editable saat memilih OPENAI_COMPATIBLE.");

        modelCombo = new JComboBox<>();
        modelCombo.setEditable(true);
        populateModelSuggestions(config.getMode(), config.getModel());
        addFormRow(form, gbc, row++, "Model:", modelCombo,
                "Preset NVIDIA (nemotron-3-ultra-550b-a55b), OpenAI (gpt-5-mini), Ollama (qwen3), atau ketik kustom.");

        apiKeyField = new JPasswordField(config.getApiKey(), 30);
        char defaultEcho = apiKeyField.getEchoChar();
        showKeyBtn = new JToggleButton("Show");
        showKeyBtn.addActionListener(e -> {
            if (showKeyBtn.isSelected()) {
                apiKeyField.setEchoChar((char) 0);
                showKeyBtn.setText("Hide");
            } else {
                apiKeyField.setEchoChar(defaultEcho);
                showKeyBtn.setText("Show");
            }
        });
        JPanel apiKeyPanel = new JPanel(new BorderLayout(6, 0));
        apiKeyPanel.add(apiKeyField, BorderLayout.CENTER);
        apiKeyPanel.add(showKeyBtn, BorderLayout.EAST);
        addFormRow(form, gbc, row++, "API Key (Opsional):", apiKeyPanel,
                "Kosongkan untuk pakai NVIDIA_API_KEY / OPENAI_API_KEY / CUSTOM_API_KEY dari python/.env (disarankan). Key di sini hanya di RAM.");

        nvidiaThinkingCheck = new JCheckBox(
                "Aktifkan NVIDIA Thinking Mode (enable_thinking) untuk Manual Analyze & Remediation",
                config.isNvidiaThinkingEnabled()
        );
        addFormRow(form, gbc, row++, "NVIDIA Thinking:", nvidiaThinkingCheck,
                "Analisis mendalam dengan reasoning_content (timeout 120s). Otomatis OFF di Auto-Scan agar cepat & hemat token.");

        cacheEnabledCheck = new JCheckBox(
                "Aktifkan Cache Analisis (TTL 60 menit default, 5 menit endpoint volatil, Single-Flight deduplication)",
                config.isCacheEnabled()
        );
        addFormRow(form, gbc, row++, "Smart Cache:", cacheEnabledCheck,
                "SHA-256 role-aware (AUTH_IDENTITY) — BOLA/IDOR beda role tetap dianalisis terpisah, request identik 0ms.");

        contextAwareCheck = new JCheckBox(
                "Aktifkan Context-Aware Flow (kirim 2 request+response terakhir per host, 8 KB/turn)",
                config.isContextAwareEnabled()
        );
        addFormRow(form, gbc, row++, "Context-Aware:", contextAwareCheck,
                "Membantu AI memahami alur login/session/otorisasi; Set-Cookie diringkas menjadi flag keamanan tanpa nilai mentah.");

        minConfidenceSpinner = new JSpinner(new SpinnerNumberModel(config.getMinConfidenceThreshold(), 0, 100, 5));
        addFormRow(form, gbc, row++, "Min Confidence (%):", minConfidenceSpinner,
                "Default 60%: temuan < threshold otomatis turun menjadi Info (bukan Issue) & langsung me-re-evaluasi History.");

        persistFindingsCheck = new JCheckBox(
                "Simpan History ke disk (~/.burpai-pro/projects/<project>-findings.jsonl, retensi 30 hari)",
                config.isPersistFindingsEnabled()
        );
        addFormRow(form, gbc, row++, "Persist Findings:", persistFindingsCheck,
                "Default OFF agar tidak meninggalkan data target di disk secara tidak sengaja antar-engagement.");

        pauseAiCheck = new JCheckBox(
                "PAUSE AI (hentikan sementara seluruh panggilan Auto-Scan & Manual ke server Python)",
                config.isPauseAiEnabled()
        );
        addFormRow(form, gbc, row++, "Pause AI:", pauseAiCheck,
                "Gunakan untuk menghentikan seluruh traffic AI seketika tanpa mengubah setting Auto-Scan.");

        autoScanCheck = new JCheckBox(
                "Aktifkan Auto-Scan Proxy (Max 3 paralel, debounce 500ms, skip binary & static assets)",
                config.isAutoScanEnabled()
        );
        addFormRow(form, gbc, row++, "Auto-Scan Proxy:", autoScanCheck,
                "PayloadGuard otomatis membatasi request 64 KB / response 256 KB dan melewati konten binary.");

        passiveScannerCheck = new JCheckBox(
                "Aktifkan Native Burp Passive Scanner (Burp Pro — lapor otomatis ke Dashboard Issues)",
                config.isPassiveScannerEnabled()
        );
        addFormRow(form, gbc, row++, "Passive Scanner:", passiveScannerCheck,
                "Dedup otomatis per ruleId + normalized URL & hanya lapor temuan >= Min Confidence. Burp Community aman fallback ke Auto-Scan/History.");

        sessionDiagnosticsCheck = new JCheckBox(
                "Aktifkan Session & Auth Diagnostics lokal 0ms (deteksi 401/403/login redirect/cookie lemah — OWASP ASVS V2/V3)",
                config.isSessionDiagnosticsEnabled()
        );
        addFormRow(form, gbc, row++, "Session/Auth ASVS:", sessionDiagnosticsCheck,
                "Berjalan lokal tanpa AI token; memberi saran konfigurasi Burp Session Handling Rules & Macro saat sesi expired.");

        loggingCheck = new JCheckBox(
                "Aktifkan Output Log di Extensions > Output (data sensitif otomatis di-mask)",
                config.isLoggingEnabled()
        );
        addFormRow(form, gbc, row++, "Extension Log:", loggingCheck,
                "Error kritis tetap dicatat di Extensions > Errors agar mudah debugging.");

        ohbrowPathField = new JTextField(config.getOhbrowExePath(), 32);
        JButton browseOhbrowBtn = new JButton("Browse...");
        browseOhbrowBtn.addActionListener(e -> {
            JFileChooser fc = new JFileChooser();
            fc.setDialogTitle("Pilih ohbrow.exe");
            fc.setFileFilter(new FileNameExtensionFilter("Executable (*.exe)", "exe"));
            if (fc.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
                File f = fc.getSelectedFile();
                if (f != null) {
                    ohbrowPathField.setText(f.getAbsolutePath());
                }
            }
        });
        JPanel ohbrowPathPanel = new JPanel(new BorderLayout(6, 0));
        ohbrowPathPanel.add(ohbrowPathField, BorderLayout.CENTER);
        ohbrowPathPanel.add(browseOhbrowBtn, BorderLayout.EAST);
        addFormRow(form, gbc, row++, "ohbrow.exe Path:", ohbrowPathPanel,
                "Kosongkan untuk auto-detect (submodule ohbrow/build/Release/ohbrow.exe atau %LOCALAPPDATA%\\Programs\\ohbrow).");

        burpProxyField = new JTextField(config.getBurpProxyUrl(), 18);
        ohbrowStartUrlField = new JTextField(config.getOhbrowStartUrl(), 22);
        ohbrowDeviceCombo = new JComboBox<>(new String[]{"desktop", "android", "iphone"});
        ohbrowDeviceCombo.setSelectedItem(OhbrowLauncher.normalizeDevice(config.getOhbrowDevice()));
        JPanel ohbrowOpts = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        ohbrowOpts.add(new JLabel("Proxy:"));
        ohbrowOpts.add(burpProxyField);
        ohbrowOpts.add(new JLabel("Start URL:"));
        ohbrowOpts.add(ohbrowStartUrlField);
        ohbrowOpts.add(new JLabel("Device:"));
        ohbrowOpts.add(ohbrowDeviceCombo);
        addFormRow(form, gbc, row++, "ohbrow --burp:", ohbrowOpts,
                "Profil terisolasi 'burp_lab', WebRTC zero-leak, dan <-loopback> agar demo_lab (127.0.0.1:8088) masuk Burp Proxy.");

        ohbrowStrictTlsCheck = new JCheckBox(
                "Strict TLS + Encrypted DNS / DoH (--burp-strict — disarankan untuk Bug Bounty)",
                config.isOhbrowStrictTls()
        );
        addFormRow(form, gbc, row++, "ohbrow TLS Mode:", ohbrowStrictTlsCheck,
                "ON = Strict TLS (wajib 1x install burp-cacert.der ke Windows CurrentUser\\Root, tolak sertifikat palsu). OFF = Lab cepat (--burp / ignore-cert).");

        JPanel btnPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 8));
        saveBtn = new JButton("Save Settings");
        testBtn = new JButton("Test Connection");
        launchOhbrowBtn = new JButton("Launch ohbrow (Burp)");
        copyTokenBtn = new JButton("Copy Server Token");
        clearQueueBtn = new JButton("Clear Queue");
        clearCacheBtn = new JButton("Clear Cache");
        resetBtn = new JButton("Reset Defaults");

        btnPanel.add(saveBtn);
        btnPanel.add(testBtn);
        btnPanel.add(launchOhbrowBtn);
        btnPanel.add(copyTokenBtn);
        btnPanel.add(clearQueueBtn);
        btnPanel.add(clearCacheBtn);
        btnPanel.add(resetBtn);

        gbc.gridx = 1;
        gbc.gridy = row * 2;
        gbc.weightx = 1.0;
        form.add(btnPanel, gbc);

        statusLabel = new JLabel("Status: Siap. Pilih provider & klik 'Test Connection' untuk verifikasi server.");
        statusLabel.setBorder(new EmptyBorder(6, 10, 4, 10));
        gbc.gridx = 0;
        gbc.gridy = row * 2 + 1;
        gbc.gridwidth = 2;
        form.add(statusLabel, gbc);

        queueStatsLabel = new JLabel("Queue: " + queueManager.getStats().formatSummary());
        queueStatsLabel.setFont(queueStatsLabel.getFont().deriveFont(Font.BOLD));
        queueStatsLabel.setBorder(new EmptyBorder(4, 10, 2, 10));
        gbc.gridx = 0;
        gbc.gridy = row * 2 + 2;
        gbc.gridwidth = 2;
        form.add(queueStatsLabel, gbc);

        cacheStatsLabel = new JLabel("Cache: " + analysisCache.getStats().formatSummary());
        cacheStatsLabel.setFont(cacheStatsLabel.getFont().deriveFont(Font.BOLD));
        cacheStatsLabel.setBorder(new EmptyBorder(2, 10, 8, 10));
        gbc.gridx = 0;
        gbc.gridy = row * 2 + 3;
        gbc.gridwidth = 2;
        form.add(cacheStatsLabel, gbc);

        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.add(form, BorderLayout.NORTH);
        add(new JScrollPane(wrapper), BorderLayout.CENTER);

        queueManager.setStatsListener(stats ->
                SwingUtilities.invokeLater(() -> queueStatsLabel.setText("Queue: " + stats.formatSummary()))
        );
        analysisCache.setStatsListener(stats ->
                SwingUtilities.invokeLater(() -> cacheStatsLabel.setText("Cache: " + stats.formatSummary()))
        );

        updateProviderFieldStates(config.getMode());
        modeCombo.addActionListener(e -> {
            String selectedMode = String.valueOf(modeCombo.getSelectedItem());
            String defaultModel = switch (selectedMode) {
                case BurpAiConfig.MODE_NVIDIA -> BurpAiConfig.DEFAULT_NVIDIA_MODEL;
                case BurpAiConfig.MODE_OLLAMA -> BurpAiConfig.DEFAULT_OLLAMA_MODEL;
                case BurpAiConfig.MODE_COMPAT -> BurpAiConfig.DEFAULT_COMPAT_MODEL;
                default -> BurpAiConfig.DEFAULT_OPENAI_MODEL;
            };
            populateModelSuggestions(selectedMode, defaultModel);
            customBaseUrlField.setText(resolveDisplayedBaseUrl(selectedMode));
            updateProviderFieldStates(selectedMode);
        });

        saveBtn.addActionListener(e -> saveSettings());
        testBtn.addActionListener(e -> runConnectionTestAsync());
        launchOhbrowBtn.addActionListener(e -> launchOhbrowAsync());
        copyTokenBtn.addActionListener(e -> {
            String tok = config.getServerToken();
            if (tok != null && !tok.isBlank()) {
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(tok), null);
                setStatus("Server token disalin ke clipboard (otomatis juga tersimpan di ~/.burpai-pro/server.token).", new Color(30, 100, 180));
            }
        });
        clearQueueBtn.addActionListener(e -> {
            int cleared = queueManager.clearPending();
            setStatus("Antrean dibersihkan (" + cleared + " pending task/debounce dibatalkan).", new Color(30, 100, 180));
        });
        clearCacheBtn.addActionListener(e -> {
            int before = analysisCache.size();
            analysisCache.clear();
            if (onCacheCleared != null) {
                onCacheCleared.run();
            }
            setStatus("Cache & Passive Deduplicator dibersihkan (" + before + " entri dihapus).", new Color(30, 100, 180));
        });
        resetBtn.addActionListener(e -> resetDefaults());
    }

    private String resolveDisplayedBaseUrl(String mode) {
        return switch (mode) {
            case BurpAiConfig.MODE_NVIDIA -> BurpAiConfig.DEFAULT_NVIDIA_BASE_URL;
            case BurpAiConfig.MODE_OLLAMA -> "http://127.0.0.1:11434";
            case BurpAiConfig.MODE_COMPAT -> config.getCustomBaseUrl();
            default -> "https://api.openai.com/v1";
        };
    }

    private void updateProviderFieldStates(String mode) {
        boolean isNvidia = BurpAiConfig.MODE_NVIDIA.equalsIgnoreCase(mode);
        boolean isOllama = BurpAiConfig.MODE_OLLAMA.equalsIgnoreCase(mode);
        boolean isCompat = BurpAiConfig.MODE_COMPAT.equalsIgnoreCase(mode);

        customBaseUrlField.setEnabled(isCompat);
        nvidiaThinkingCheck.setEnabled(isNvidia);
        apiKeyField.setEnabled(!isOllama);
        showKeyBtn.setEnabled(!isOllama);
    }

    private void addFormRow(
            JPanel form,
            GridBagConstraints gbc,
            int row,
            String labelText,
            JComponent inputComponent,
            String helperText
    ) {
        gbc.gridwidth = 1;
        gbc.gridx = 0;
        gbc.gridy = row * 2;
        gbc.weightx = 0.0;
        JLabel label = new JLabel(labelText);
        label.setFont(label.getFont().deriveFont(Font.BOLD));
        form.add(label, gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        form.add(inputComponent, gbc);

        gbc.gridx = 1;
        gbc.gridy = row * 2 + 1;
        JLabel hint = new JLabel(helperText);
        hint.setFont(hint.getFont().deriveFont(Font.ITALIC, Math.max(10f, hint.getFont().getSize() - 1.5f)));
        hint.setForeground(UIManager.getColor("Label.disabledForeground"));
        form.add(hint, gbc);
    }

    private void populateModelSuggestions(String mode, String selectedModel) {
        modelCombo.removeAllItems();
        String[] presets = switch (mode) {
            case BurpAiConfig.MODE_NVIDIA -> NVIDIA_MODELS;
            case BurpAiConfig.MODE_OLLAMA -> OLLAMA_MODELS;
            case BurpAiConfig.MODE_COMPAT -> COMPAT_MODELS;
            default -> OPENAI_MODELS;
        };
        for (String preset : presets) {
            modelCombo.addItem(preset);
        }
        if (selectedModel != null && !selectedModel.isBlank()) {
            modelCombo.setSelectedItem(selectedModel.trim());
        }
    }

    private String getSelectedModelText() {
        Object editorItem = modelCombo.getEditor().getItem();
        if (editorItem != null && !editorItem.toString().isBlank()) {
            return editorItem.toString().trim();
        }
        Object selected = modelCombo.getSelectedItem();
        return selected == null ? BurpAiConfig.DEFAULT_NVIDIA_MODEL : selected.toString().trim();
    }

    private void saveSettings() {
        String url = BurpAiConfig.normalizeServerUrl(serverUrlField.getText());
        String mode = String.valueOf(modeCombo.getSelectedItem());
        String model = getSelectedModelText();
        String apiKey = new String(apiKeyField.getPassword()).trim();

        config.setServerUrl(url);
        config.setMode(mode);
        if (BurpAiConfig.MODE_COMPAT.equals(mode)) {
            config.setCustomBaseUrl(BurpAiConfig.normalizeHttpUrl(
                    customBaseUrlField.getText(),
                    BurpAiConfig.DEFAULT_COMPAT_BASE_URL
            ));
        }
        config.setModel(model);
        config.setApiKey(apiKey);
        config.setNvidiaThinkingEnabled(nvidiaThinkingCheck.isSelected());
        config.setCacheEnabled(cacheEnabledCheck.isSelected());
        config.setContextAwareEnabled(contextAwareCheck.isSelected());
        config.setMinConfidenceThreshold(((Number) minConfidenceSpinner.getValue()).intValue());
        config.setPersistFindingsEnabled(persistFindingsCheck.isSelected());
        config.setPauseAiEnabled(pauseAiCheck.isSelected());
        config.setAutoScanEnabled(autoScanCheck.isSelected());
        config.setPassiveScannerEnabled(passiveScannerCheck.isSelected());
        config.setSessionDiagnosticsEnabled(sessionDiagnosticsCheck.isSelected());
        config.setLoggingEnabled(loggingCheck.isSelected());
        config.setOhbrowExePath(ohbrowPathField.getText());
        config.setBurpProxyUrl(OhbrowLauncher.normalizeProxyUrl(burpProxyField.getText()));
        config.setOhbrowStartUrl(OhbrowLauncher.normalizeStartUrl(ohbrowStartUrlField.getText()));
        config.setOhbrowDevice(String.valueOf(ohbrowDeviceCombo.getSelectedItem()));
        config.setOhbrowStrictTls(ohbrowStrictTlsCheck.isSelected());

        config.saveToPreferences(api.persistence().preferences());
        serverUrlField.setText(config.getServerUrl());
        customBaseUrlField.setText(resolveDisplayedBaseUrl(config.getMode()));
        burpProxyField.setText(config.getBurpProxyUrl());
        ohbrowStartUrlField.setText(config.getOhbrowStartUrl());

        String thinkingInfo = BurpAiConfig.MODE_NVIDIA.equals(config.getMode())
                ? " | Thinking: " + (config.isNvidiaThinkingEnabled() ? "ON" : "OFF")
                : "";

        setStatus(
                String.format(
                        "Tersimpan | Mode: %s | Model: %s%s | Cache: %s | Auto-Scan: %s | Log: %s",
                        config.getMode(),
                        config.getModel(),
                        thinkingInfo,
                        config.isCacheEnabled() ? "ON" : "OFF",
                        config.isAutoScanEnabled() ? "ON" : "OFF",
                        config.isLoggingEnabled() ? "ON" : "OFF"
                ),
                new Color(0, 128, 64)
        );

        if (onSettingsSaved != null) {
            onSettingsSaved.run();
        }
    }

    private void resetDefaults() {
        serverUrlField.setText(BurpAiConfig.DEFAULT_SERVER_URL);
        modeCombo.setSelectedItem(BurpAiConfig.DEFAULT_MODE);
        customBaseUrlField.setText(resolveDisplayedBaseUrl(BurpAiConfig.DEFAULT_MODE));
        populateModelSuggestions(BurpAiConfig.DEFAULT_MODE, BurpAiConfig.DEFAULT_NVIDIA_MODEL);
        updateProviderFieldStates(BurpAiConfig.DEFAULT_MODE);
        apiKeyField.setText("");
        nvidiaThinkingCheck.setSelected(false);
        cacheEnabledCheck.setSelected(true);
        contextAwareCheck.setSelected(true);
        minConfidenceSpinner.setValue(60);
        persistFindingsCheck.setSelected(false);
        pauseAiCheck.setSelected(false);
        autoScanCheck.setSelected(false);
        passiveScannerCheck.setSelected(true);
        sessionDiagnosticsCheck.setSelected(true);
        loggingCheck.setSelected(true);
        ohbrowPathField.setText("");
        burpProxyField.setText(OhbrowLauncher.DEFAULT_BURP_PROXY);
        ohbrowStartUrlField.setText(OhbrowLauncher.DEFAULT_START_URL);
        ohbrowDeviceCombo.setSelectedItem(OhbrowLauncher.DEFAULT_DEVICE);
        ohbrowStrictTlsCheck.setSelected(true);
        saveSettings();
        setStatus("Settings dikembalikan ke default NVIDIA NIM (aman & hemat).", new Color(30, 100, 180));
    }

    private void runConnectionTestAsync() {
        String url = BurpAiConfig.normalizeServerUrl(serverUrlField.getText());
        String mode = String.valueOf(modeCombo.getSelectedItem());
        String customBaseUrl = BurpAiConfig.MODE_COMPAT.equals(mode)
                ? BurpAiConfig.normalizeHttpUrl(customBaseUrlField.getText(), BurpAiConfig.DEFAULT_COMPAT_BASE_URL)
                : config.getCustomBaseUrl();
        String model = getSelectedModelText();
        String apiKey = new String(apiKeyField.getPassword()).trim();

        testBtn.setEnabled(false);
        setStatus("Menguji koneksi ke " + url + " (" + mode + " / " + model + ")...", new Color(180, 120, 0));

        testExecutor.submit(() -> {
            AiHttpClient.AiResult result = httpClient.testConnection(
                    url, mode, model, customBaseUrl, apiKey, config.getServerToken()
            );
            SwingUtilities.invokeLater(() -> {
                testBtn.setEnabled(true);
                if (result.success()) {
                    boolean isWarning = "warning".equalsIgnoreCase(result.status());
                    Color color = isWarning ? new Color(185, 115, 0) : new Color(0, 135, 65);
                    String prefix = isWarning ? "WARNING" : "CONNECTED";
                    setStatus(
                            String.format("%s (%dms) — %s", prefix, result.latencyMs(), result.content()),
                            color
                    );
                    if (config.isLoggingEnabled()) {
                        api.logging().logToOutput("[BurpAI Pro] Test Connection " + prefix + " (" + result.latencyMs() + "ms): " + result.content());
                    }
                } else {
                    setStatus("FAILED — " + result.errorMessage(), new Color(190, 40, 40));
                    api.logging().logToError("[BurpAI Pro] Test Connection gagal: " + result.errorMessage());
                }
            });
        });
    }

    private void launchOhbrowAsync() {
        String exePath = ohbrowPathField.getText().trim();
        String proxyUrl = OhbrowLauncher.normalizeProxyUrl(burpProxyField.getText());
        String startUrl = OhbrowLauncher.normalizeStartUrl(ohbrowStartUrlField.getText());
        String device = String.valueOf(ohbrowDeviceCombo.getSelectedItem());
        boolean strictTls = ohbrowStrictTlsCheck.isSelected();
        String flagLabel = strictTls ? "--burp-strict=" : "--burp=";

        launchOhbrowBtn.setEnabled(false);
        setStatus("Meluncurkan ohbrow dengan " + flagLabel + proxyUrl + "...", new Color(30, 100, 180));
        testExecutor.submit(() -> {
            OhbrowLauncher.LaunchOutcome out = OhbrowLauncher.launch(exePath, proxyUrl, device, startUrl, strictTls);
            SwingUtilities.invokeLater(() -> {
                launchOhbrowBtn.setEnabled(true);
                if (out.started()) {
                    setStatus(out.message() + " [" + out.resolvedExecutable() + "]", new Color(0, 135, 65));
                    if (config.isLoggingEnabled()) {
                        api.logging().logToOutput("[BurpAI Pro] " + out.message() + " (" + out.resolvedExecutable() + ")");
                    }
                } else {
                    setStatus("FAILED — " + out.message(), new Color(190, 40, 40));
                    JOptionPane.showMessageDialog(this, out.message(), "Launch ohbrow Gagal", JOptionPane.WARNING_MESSAGE);
                }
            });
        });
    }

    private void setStatus(String message, Color color) {
        statusLabel.setText("Status: " + message);
        statusLabel.setForeground(color);
    }
}
