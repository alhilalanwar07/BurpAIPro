package burp.ui;

import burp.client.AiHttpClient;
import burp.config.BurpAiConfig;
import burp.core.AnalysisCache;
import burp.core.ApiSurfaceExtractor;
import burp.core.DashboardMetrics;
import burp.core.RequestQueueManager;
import burp.model.FindingStore;

import javax.swing.*;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.TitledBorder;
import javax.swing.table.AbstractTableModel;
import java.awt.*;
import java.util.List;
import java.util.concurrent.ExecutorService;

/**
 * Observability Dashboard Tab (Feature #14 — BurpAI Pro v2.1.1).
 *
 * <p>Displays live KPI cards, server circuit-breaker & daily token budget health,
 * Top Affected Hosts table, and custom Java2D charts that sample {@link UIManager}
 * colors dynamically inside {@code paintComponent} (§4 #14 v2.1.1) so they stay legible
 * on both Burp Dark Theme and Burp Light Theme.</p>
 */
public final class DashboardPanel extends JPanel {
    private final BurpAiConfig config;
    private final FindingStore findingStore;
    private final AnalysisCache<AiHttpClient.AiResult> analysisCache;
    private final RequestQueueManager queueManager;
    private final ApiSurfaceExtractor apiSurfaceExtractor;
    private final AiHttpClient httpClient;
    private final ExecutorService executor;

    private final KpiCard scannedCard;
    private final KpiCard findingsCard;
    private final KpiCard cacheCard;
    private final KpiCard latencyCard;
    private final KpiCard surfaceCard;
    private final KpiCard serverHealthCard;

    private final SeverityChartPanel severityChart;
    private final CategoryChartPanel categoryChart;
    private final HostTableModel hostTableModel;
    private final JLabel statusBanner;
    private final JButton refreshBtn;
    private final Timer refreshCoalesceTimer;

    private volatile AiHttpClient.HealthInfo lastHealth;

    public DashboardPanel(
            BurpAiConfig config,
            FindingStore findingStore,
            AnalysisCache<AiHttpClient.AiResult> analysisCache,
            RequestQueueManager queueManager,
            ApiSurfaceExtractor apiSurfaceExtractor,
            AiHttpClient httpClient,
            ExecutorService executor
    ) {
        this.config = config;
        this.findingStore = findingStore;
        this.analysisCache = analysisCache;
        this.queueManager = queueManager;
        this.apiSurfaceExtractor = apiSurfaceExtractor;
        this.httpClient = httpClient;
        this.executor = executor;

        setLayout(new BorderLayout(10, 10));
        setBorder(new EmptyBorder(12, 14, 12, 14));

        // Top Header + Controls
        JPanel headerBar = new JPanel(new BorderLayout(8, 4));
        JPanel titleBox = new JPanel(new GridLayout(0, 1, 2, 2));
        JLabel title = new JLabel("BurpAI Pro v2.1.1 — Observability Dashboard");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 18f));
        statusBanner = new JLabel("Provider: " + config.getMode() + " | Model: " + config.getModel() + " | Server Health: Checking...");
        titleBox.add(title);
        titleBox.add(statusBanner);

        refreshBtn = new JButton("Refresh Metrics & /health");
        refreshBtn.addActionListener(e -> {
            refreshMetrics();
            pollServerHealthAsync();
        });
        JPanel rightCtrl = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 4));
        rightCtrl.add(refreshBtn);

        headerBar.add(titleBox, BorderLayout.CENTER);
        headerBar.add(rightCtrl, BorderLayout.EAST);
        add(headerBar, BorderLayout.NORTH);

        // KPI Cards Grid (2x3)
        JPanel kpiGrid = new JPanel(new GridLayout(2, 3, 10, 10));
        scannedCard = new KpiCard("Total Analyzed", "0", "Fixed: 0 | FP: 0 | LowConf: 0");
        findingsCard = new KpiCard("Active Findings", "0", "Critical/High: 0");
        cacheCard = new KpiCard("Cache Hit Rate", "0.0%", "Hits: 0 | Miss: 0");
        latencyCard = new KpiCard("Avg AI Latency", "0 ms", "Queue: 0 active / 0 queued");
        surfaceCard = new KpiCard("API Surface Inventory", "0", "OpenAPI & GraphQL: 0");
        serverHealthCard = new KpiCard("Python Server & Budget", "Checking...", "Breaker: - | Tokens: -");

        kpiGrid.add(scannedCard);
        kpiGrid.add(findingsCard);
        kpiGrid.add(cacheCard);
        kpiGrid.add(latencyCard);
        kpiGrid.add(surfaceCard);
        kpiGrid.add(serverHealthCard);

        // Charts Row (Side-by-side Java2D theme-adaptive horizontal bar charts)
        severityChart = new SeverityChartPanel();
        severityChart.setBorder(new TitledBorder("Severity Distribution (Adaptive Dark/Light Chart)"));
        severityChart.setPreferredSize(new Dimension(380, 230));

        categoryChart = new CategoryChartPanel();
        categoryChart.setBorder(new TitledBorder("Top Vulnerability Categories (VulnCatalog CWE/OWASP)"));
        categoryChart.setPreferredSize(new Dimension(440, 230));

        JPanel chartsRow = new JPanel(new GridLayout(1, 2, 10, 10));
        chartsRow.add(severityChart);
        chartsRow.add(categoryChart);

        // Bottom: Top Affected Hosts Table
        hostTableModel = new HostTableModel();
        JTable hostTable = new JTable(hostTableModel);
        hostTable.setFillsViewportHeight(true);
        JScrollPane hostScroll = new JScrollPane(hostTable);
        hostScroll.setBorder(new TitledBorder("Top Affected Hosts"));
        hostScroll.setPreferredSize(new Dimension(800, 145));

        JPanel centerStack = new JPanel(new BorderLayout(10, 10));
        centerStack.add(kpiGrid, BorderLayout.NORTH);
        centerStack.add(chartsRow, BorderLayout.CENTER);
        centerStack.add(hostScroll, BorderLayout.SOUTH);

        add(new JScrollPane(centerStack), BorderLayout.CENTER);

        // Coalesced refresh timer (500ms) to avoid EDT spam
        refreshCoalesceTimer = new Timer(500, e -> refreshMetrics());
        refreshCoalesceTimer.setRepeats(false);

        Runnable scheduleRefresh = () -> SwingUtilities.invokeLater(() -> {
            if (!refreshCoalesceTimer.isRunning()) {
                refreshCoalesceTimer.restart();
            }
        });
        findingStore.addChangeListener(scheduleRefresh);
        apiSurfaceExtractor.addChangeListener(scheduleRefresh);

        refreshMetrics();
    }

    public void updateServerHealth(AiHttpClient.HealthInfo health) {
        this.lastHealth = health;
        SwingUtilities.invokeLater(this::renderServerHealth);
    }

    public void pollServerHealthAsync() {
        refreshBtn.setEnabled(false);
        executor.submit(() -> {
            AiHttpClient.HealthInfo info = httpClient.fetchHealth(config.getServerUrl());
            this.lastHealth = info;
            SwingUtilities.invokeLater(() -> {
                refreshBtn.setEnabled(true);
                renderServerHealth();
            });
        });
    }

    public void refreshMetrics() {
        DashboardMetrics.Snapshot snap = DashboardMetrics.compute(
                findingStore.snapshot(),
                analysisCache.getStats(),
                queueManager.getStats(),
                apiSurfaceExtractor.getStats()
        );

        scannedCard.update(
                String.valueOf(snap.totalScanned()),
                String.format("Fixed: %d | FP: %d | LowConf Info: %d",
                        snap.fixedCount(), snap.falsePositives(), snap.downgradedToInfoCount())
        );
        findingsCard.update(
                String.valueOf(snap.totalFindings()),
                "Critical/High: " + snap.criticalAndHighCount()
                        + " | Medium: " + snap.severity().medium()
                        + " | Low: " + snap.severity().low()
        );
        cacheCard.update(
                String.format("%.1f%%", snap.cacheHitRatePercent()),
                "Hits: " + snap.cacheHits() + " | Miss: " + snap.cacheMisses()
        );
        latencyCard.update(
                String.format("%.0f ms", snap.avgAiLatencyMs()),
                "Queue: " + snap.queueActive() + " active / " + snap.queueQueued() + " queued"
        );
        surfaceCard.update(
                String.valueOf(snap.inventoryTotal()),
                "OpenAPI & GraphQL items: " + snap.openApiAndGraphQlCount()
        );

        severityChart.setBreakdown(snap.severity());
        categoryChart.setCategories(snap.topCategories());
        hostTableModel.setRows(snap.topHosts());
        renderServerHealth();
    }

    private void renderServerHealth() {
        String pauseTag = config.isPauseAiEnabled() ? " [PAUSED]" : "";
        AiHttpClient.HealthInfo h = lastHealth;
        if (h == null) {
            statusBanner.setText("Provider: " + config.getMode() + " | Model: " + config.getModel() + pauseTag + " | Server: belum diperiksa");
            serverHealthCard.update("Unknown", "Klik 'Refresh Metrics & /health'");
            return;
        }
        if (!h.reachable()) {
            statusBanner.setText("Provider: " + config.getMode() + " | Model: " + config.getModel() + pauseTag
                    + " | Python Server OFFLINE (fitur lokal 0ms tetap aktif)");
            serverHealthCard.update("OFFLINE", "Server Python tidak terjangkau");
            return;
        }

        String breaker = h.breakerState() == null ? "unknown" : h.breakerState().toUpperCase();
        String tokenStr = h.dailyTokenCap() > 0
                ? String.format("%d / %d tokens", h.dailyTokensUsed(), h.dailyTokenCap())
                : (h.dailyTokensUsed() + " tokens (unlimited)");
        boolean breakerOpen = "OPEN".equalsIgnoreCase(breaker);

        statusBanner.setText(String.format(
                "Provider: %s | Model: %s%s | Schema v%d | Auth: %s | Breaker: %s",
                config.getMode(), config.getModel(), pauseTag, h.schemaVersion(),
                h.authRequired() ? "TOKEN_ON" : "DEV_MODE", breaker
        ));
        serverHealthCard.update(
                breakerOpen ? "BREAKER OPEN" : "ONLINE",
                "Breaker: " + breaker + " | Budget: " + tokenStr
        );
    }

    public void stopTimers() {
        if (refreshCoalesceTimer != null && refreshCoalesceTimer.isRunning()) {
            refreshCoalesceTimer.stop();
        }
    }

    // ---------- KPI Card ----------

    private static final class KpiCard extends JPanel {
        private final JLabel valueLabel;
        private final JLabel subLabel;

        KpiCard(String title, String initialValue, String initialSub) {
            setLayout(new BorderLayout(4, 4));
            setBorder(new CompoundBorder(
                    BorderFactory.createLineBorder(UIManager.getColor("Component.borderColor") != null
                            ? UIManager.getColor("Component.borderColor") : Color.GRAY, 1, true),
                    new EmptyBorder(10, 12, 10, 12)
            ));

            JLabel titleLabel = new JLabel(title);
            titleLabel.setFont(titleLabel.getFont().deriveFont(Font.BOLD, 12f));

            valueLabel = new JLabel(initialValue);
            valueLabel.setFont(valueLabel.getFont().deriveFont(Font.BOLD, 22f));

            subLabel = new JLabel(initialSub);
            subLabel.setFont(subLabel.getFont().deriveFont(Font.PLAIN, 11f));

            add(titleLabel, BorderLayout.NORTH);
            add(valueLabel, BorderLayout.CENTER);
            add(subLabel, BorderLayout.SOUTH);
        }

        void update(String value, String sub) {
            valueLabel.setText(value);
            subLabel.setText(sub);
        }
    }

    // ---------- Theme-Adaptive Java2D Severity Bar Chart (§4 #14 v2.1.1) ----------

    private static final class SeverityChartPanel extends JPanel {
        private DashboardMetrics.SeverityBreakdown data = new DashboardMetrics.SeverityBreakdown(0, 0, 0, 0, 0, 0);

        void setBreakdown(DashboardMetrics.SeverityBreakdown breakdown) {
            this.data = breakdown == null ? new DashboardMetrics.SeverityBreakdown(0, 0, 0, 0, 0, 0) : breakdown;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

                Color bg = resolveThemeColor("Panel.background", Color.WHITE);
                Color fg = resolveThemeColor("Label.foreground", Color.DARK_GRAY);
                boolean dark = DashboardMetrics.isDarkBackground(bg.getRed(), bg.getGreen(), bg.getBlue());
                Color trackColor = dark ? new Color(62, 66, 74) : new Color(228, 232, 238);

                String[] labels = {"Critical", "High", "Medium", "Low", "Info", "CLEAN"};
                int[] counts = {data.critical(), data.high(), data.medium(), data.low(), data.info(), data.clean()};
                Color[] barColors = dark
                        ? new Color[]{
                        new Color(248, 113, 113), new Color(251, 146, 60), new Color(250, 204, 21),
                        new Color(96, 165, 250), new Color(148, 163, 184), new Color(74, 222, 128)
                }
                        : new Color[]{
                        new Color(220, 38, 38), new Color(234, 88, 12), new Color(202, 138, 4),
                        new Color(37, 99, 235), new Color(100, 116, 139), new Color(22, 163, 74)
                };

                Insets ins = getInsets();
                int x = ins.left + 12;
                int y = ins.top + 14;
                int availW = Math.max(120, getWidth() - ins.left - ins.right - 24);
                int availH = Math.max(120, getHeight() - ins.top - ins.bottom - 20);
                int rowH = Math.max(22, availH / labels.length);
                int barH = Math.max(12, rowH - 10);
                int labelW = 68;
                int countW = 72;
                int barMaxW = Math.max(40, availW - labelW - countW - 12);

                int maxVal = data.maxBucket();
                int total = data.total();
                g2.setFont(getFont().deriveFont(Font.BOLD, 12f));
                FontMetrics fm = g2.getFontMetrics();

                for (int i = 0; i < labels.length; i++) {
                    int rowY = y + i * rowH;
                    int textY = rowY + ((barH + fm.getAscent() - fm.getDescent()) / 2);

                    g2.setColor(fg);
                    g2.drawString(labels[i], x, textY);

                    int barX = x + labelW;
                    g2.setColor(trackColor);
                    g2.fillRoundRect(barX, rowY, barMaxW, barH, 6, 6);

                    if (counts[i] > 0) {
                        int fillW = Math.max(6, (int) Math.round((counts[i] / (double) maxVal) * barMaxW));
                        g2.setColor(barColors[i]);
                        g2.fillRoundRect(barX, rowY, fillW, barH, 6, 6);
                    }

                    double pct = total == 0 ? 0.0 : (counts[i] * 100.0) / total;
                    g2.setColor(fg);
                    g2.drawString(String.format("%d (%.0f%%)", counts[i], pct), barX + barMaxW + 8, textY);
                }
            } finally {
                g2.dispose();
            }
        }
    }

    // ---------- Theme-Adaptive Java2D Top Categories Chart (§4 #14 v2.1.1) ----------

    private static final class CategoryChartPanel extends JPanel {
        private List<DashboardMetrics.CategoryCount> categories = List.of();

        void setCategories(List<DashboardMetrics.CategoryCount> categories) {
            this.categories = categories == null ? List.of() : categories;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

                Color bg = resolveThemeColor("Panel.background", Color.WHITE);
                Color fg = resolveThemeColor("Label.foreground", Color.DARK_GRAY);
                boolean dark = DashboardMetrics.isDarkBackground(bg.getRed(), bg.getGreen(), bg.getBlue());
                Color trackColor = dark ? new Color(62, 66, 74) : new Color(228, 232, 238);
                Color barColor = dark ? new Color(129, 140, 248) : new Color(79, 70, 229);

                Insets ins = getInsets();
                if (categories.isEmpty()) {
                    g2.setColor(fg);
                    g2.setFont(getFont().deriveFont(Font.ITALIC, 12f));
                    g2.drawString("Belum ada temuan non-CLEAN untuk diklasifikasikan.", ins.left + 16, ins.top + 36);
                    return;
                }

                int x = ins.left + 12;
                int y = ins.top + 12;
                int availW = Math.max(160, getWidth() - ins.left - ins.right - 24);
                int availH = Math.max(120, getHeight() - ins.top - ins.bottom - 18);
                int rows = Math.min(categories.size(), DashboardMetrics.MAX_TOP_CATEGORIES);
                int rowH = Math.max(22, Math.min(34, availH / Math.max(1, rows)));
                int barH = Math.max(12, rowH - 10);
                int labelW = Math.min(195, availW / 2);
                int countW = 36;
                int barMaxW = Math.max(40, availW - labelW - countW - 12);

                int maxCount = Math.max(1, categories.get(0).count());
                g2.setFont(getFont().deriveFont(Font.PLAIN, 11.5f));
                FontMetrics fm = g2.getFontMetrics();

                for (int i = 0; i < rows; i++) {
                    DashboardMetrics.CategoryCount item = categories.get(i);
                    int rowY = y + i * rowH;
                    int textY = rowY + ((barH + fm.getAscent() - fm.getDescent()) / 2);

                    String label = item.rule().ruleId() + " (" + item.rule().cweId() + ")";
                    if (fm.stringWidth(label) > labelW - 6) {
                        label = item.rule().ruleId();
                    }
                    g2.setColor(fg);
                    g2.drawString(label, x, textY);

                    int barX = x + labelW;
                    g2.setColor(trackColor);
                    g2.fillRoundRect(barX, rowY, barMaxW, barH, 6, 6);

                    int fillW = Math.max(6, (int) Math.round((item.count() / (double) maxCount) * barMaxW));
                    g2.setColor(barColor);
                    g2.fillRoundRect(barX, rowY, fillW, barH, 6, 6);

                    g2.setColor(fg);
                    g2.drawString(String.valueOf(item.count()), barX + barMaxW + 8, textY);
                }
            } finally {
                g2.dispose();
            }
        }
    }

    private static Color resolveThemeColor(String uiKey, Color fallback) {
        Color c = UIManager.getColor(uiKey);
        return c != null ? c : fallback;
    }

    // ---------- Top Affected Hosts Table ----------

    private static final class HostTableModel extends AbstractTableModel {
        private static final String[] COLS = {"Host", "Non-CLEAN Findings", "Critical / High"};
        private List<DashboardMetrics.HostCount> rows = List.of();

        void setRows(List<DashboardMetrics.HostCount> newRows) {
            this.rows = newRows == null ? List.of() : newRows;
            fireTableDataChanged();
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLS.length; }
        @Override public String getColumnName(int column) { return COLS[column]; }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            DashboardMetrics.HostCount r = rows.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> r.host();
                case 1 -> r.findingsCount();
                case 2 -> r.highCriticalCount();
                default -> "";
            };
        }
    }
}
