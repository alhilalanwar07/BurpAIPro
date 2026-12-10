package burp.ui;

import burp.client.AiHttpClient;
import burp.config.BurpAiConfig;
import burp.core.AnalysisCache;
import burp.core.ApiSurfaceExtractor;
import burp.core.DashboardMetrics;
import burp.core.OhbrowLauncher;
import burp.core.RequestQueueManager;
import burp.model.FindingRecord;
import burp.model.FindingStore;
import burp.model.VulnCatalog;

import javax.swing.*;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.TitledBorder;
import javax.swing.table.AbstractTableModel;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;

/**
 * Interactive Observability Dashboard Tab (Feature #14 — BurpAI Pro v2.1.1).
 *
 * <p>Displays live KPI cards, server circuit-breaker & daily token budget health,
 * clickable Top Affected Hosts table, and interactive custom Java2D charts that sample
 * {@link UIManager} colors dynamically inside {@code paintComponent} (§4 #14 v2.1.1).
 * Clicking any Severity bar, VulnCatalog category bar, or Host row opens an instant
 * drill-down inspector with direct jump-to-History filtering.</p>
 */
public final class DashboardPanel extends JPanel {

    public interface HistoryNavigator {
        void openHistoryForCategory(VulnCatalog rule);
        void openHistoryForRisk(String risk);
        void openHistoryForHost(String host);
    }

    private final BurpAiConfig config;
    private final FindingStore findingStore;
    private final AnalysisCache<AiHttpClient.AiResult> analysisCache;
    private final RequestQueueManager queueManager;
    private final ApiSurfaceExtractor apiSurfaceExtractor;
    private final AiHttpClient httpClient;
    private final ExecutorService executor;
    private final HistoryNavigator historyNavigator;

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
    private final JButton launchOhbrowBtn;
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
            ExecutorService executor,
            HistoryNavigator historyNavigator
    ) {
        this.config = config;
        this.findingStore = findingStore;
        this.analysisCache = analysisCache;
        this.queueManager = queueManager;
        this.apiSurfaceExtractor = apiSurfaceExtractor;
        this.httpClient = httpClient;
        this.executor = executor;
        this.historyNavigator = historyNavigator;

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

        launchOhbrowBtn = new JButton("Launch ohbrow (Burp)");
        launchOhbrowBtn.setToolTipText("Luncurkan browser ohbrow tersambung ke Burp Proxy (--burp-strict / --burp sesuai Settings)");
        launchOhbrowBtn.addActionListener(e -> launchOhbrowFromDashboard());

        refreshBtn = new JButton("Refresh Metrics & /health");
        refreshBtn.addActionListener(e -> {
            refreshMetrics();
            pollServerHealthAsync();
        });
        JPanel rightCtrl = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 4));
        rightCtrl.add(launchOhbrowBtn);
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

        // Charts Row (Interactive clickable Java2D theme-adaptive horizontal bar charts)
        severityChart = new SeverityChartPanel(this::onSeverityClicked);
        severityChart.setBorder(new TitledBorder("Severity Distribution (Klik bar untuk detail)"));
        severityChart.setPreferredSize(new Dimension(380, 230));

        categoryChart = new CategoryChartPanel(this::onCategoryClicked);
        categoryChart.setBorder(new TitledBorder("Top Vulnerability Categories — VulnCatalog CWE/OWASP (Klik bar untuk detail)"));
        categoryChart.setPreferredSize(new Dimension(440, 230));

        JPanel chartsRow = new JPanel(new GridLayout(1, 2, 10, 10));
        chartsRow.add(severityChart);
        chartsRow.add(categoryChart);

        // Bottom: Clickable Top Affected Hosts Table
        hostTableModel = new HostTableModel();
        JTable hostTable = new JTable(hostTableModel);
        hostTable.setFillsViewportHeight(true);
        hostTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        hostTable.setToolTipText("Klik ganda baris host untuk melihat daftar temuan pada host tersebut");
        hostTable.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) {
                    int row = hostTable.getSelectedRow();
                    if (row >= 0) {
                        DashboardMetrics.HostCount hc = hostTableModel.getRowAt(row);
                        if (hc != null) {
                            onHostClicked(hc.host());
                        }
                    }
                }
            }
        });
        JScrollPane hostScroll = new JScrollPane(hostTable);
        hostScroll.setBorder(new TitledBorder("Top Affected Hosts (Klik ganda untuk detail temuan)"));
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

    private void onCategoryClicked(DashboardMetrics.CategoryCount cat) {
        if (cat == null) {
            return;
        }
        VulnCatalog rule = cat.rule();
        List<FindingRecord> matched = DashboardMetrics.filterByCategory(findingStore.snapshot(), rule);
        String title = rule.ruleId() + " (" + rule.cweId() + ") — " + matched.size() + " Temuan";
        String subtitle = rule.shortDescription() + " | " + rule.owaspRef() + " | Ref: " + rule.helpUri();
        Runnable jump = historyNavigator != null ? () -> historyNavigator.openHistoryForCategory(rule) : null;
        showDrillDownDialog(title, subtitle, matched, jump);
    }

    private void onSeverityClicked(String riskBucket) {
        if (riskBucket == null || riskBucket.isBlank()) {
            return;
        }
        List<FindingRecord> matched = DashboardMetrics.filterByRisk(findingStore.snapshot(), riskBucket);
        String title = "Severity: " + riskBucket + " — " + matched.size() + " Item";
        String subtitle = "Daftar seluruh hasil analisis dengan tingkat risiko " + riskBucket + ".";
        Runnable jump = historyNavigator != null ? () -> historyNavigator.openHistoryForRisk(riskBucket) : null;
        showDrillDownDialog(title, subtitle, matched, jump);
    }

    private void onHostClicked(String host) {
        if (host == null || host.isBlank()) {
            return;
        }
        List<FindingRecord> matched = DashboardMetrics.filterByHost(findingStore.snapshot(), host);
        String title = "Host: " + host + " — " + matched.size() + " Temuan";
        String subtitle = "Daftar temuan non-CLEAN yang terdeteksi pada host " + host + ".";
        Runnable jump = historyNavigator != null ? () -> historyNavigator.openHistoryForHost(host) : null;
        showDrillDownDialog(title, subtitle, matched, jump);
    }

    private void showDrillDownDialog(
            String title,
            String subtitle,
            List<FindingRecord> records,
            Runnable onOpenInHistory
    ) {
        if (records == null || records.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    "Tidak ada temuan untuk kategori ini saat ini.",
                    title,
                    JOptionPane.INFORMATION_MESSAGE
            );
            return;
        }

        Window owner = SwingUtilities.getWindowAncestor(this);
        JDialog dialog = new JDialog(owner, title, Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setLayout(new BorderLayout(10, 10));
        ((JComponent) dialog.getContentPane()).setBorder(new EmptyBorder(12, 14, 12, 14));

        JPanel head = new JPanel(new GridLayout(0, 1, 2, 2));
        JLabel titleLbl = new JLabel(title);
        titleLbl.setFont(titleLbl.getFont().deriveFont(Font.BOLD, 15f));
        JLabel subLbl = new JLabel(subtitle);
        head.add(titleLbl);
        head.add(subLbl);
        dialog.add(head, BorderLayout.NORTH);

        DrillDownTableModel model = new DrillDownTableModel(records);
        JTable tbl = new JTable(model);
        tbl.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        tbl.setAutoCreateRowSorter(true);
        int[] widths = {72, 62, 280, 74, 54, 240, 82};
        for (int i = 0; i < widths.length; i++) {
            tbl.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }

        JTextArea detailArea = new JTextArea();
        detailArea.setEditable(false);
        detailArea.setLineWrap(true);
        detailArea.setWrapStyleWord(true);
        detailArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

        Runnable renderRow = () -> {
            int vr = tbl.getSelectedRow();
            if (vr < 0) {
                return;
            }
            int mr = tbl.convertRowIndexToModel(vr);
            FindingRecord r = model.getAt(mr);
            if (r == null) {
                return;
            }
            VulnCatalog rule = VulnCatalog.classify(r.vuln(), r.evidence());
            String confStr = r.confidence() >= 0 ? r.confidence() + "%" : "N/A";
            StringBuilder sb = new StringBuilder(512);
            sb.append("Target       : ").append(r.method()).append(' ').append(r.url()).append('\n')
                    .append("Catalog      : ").append(rule.ruleId()).append(" (").append(rule.cweId())
                    .append(" / ").append(rule.owaspRef()).append(")\n")
                    .append("Risk / Conf  : ").append(r.risk()).append(" | Confidence: ").append(confStr)
                    .append(" | Provider: ").append(r.provider()).append(" / ").append(r.model()).append('\n')
                    .append("Vulnerability: ").append(r.vuln()).append("\n\n")
                    .append("=== BUKTI / EVIDENCE ===\n")
                    .append(r.evidence().isBlank() ? "-" : r.evidence()).append("\n\n")
                    .append("=== REKOMENDASI PERBAIKAN (FIX) ===\n")
                    .append(r.remediation().isBlank() ? "-" : r.remediation()).append("\n\n")
                    .append("=== VERIFIKASI AMAN ===\n")
                    .append(r.verification().isBlank() ? "-" : r.verification());
            detailArea.setText(sb.toString());
            detailArea.setCaretPosition(0);
        };

        tbl.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                renderRow.run();
            }
        });
        if (tbl.getRowCount() > 0) {
            tbl.setRowSelectionInterval(0, 0);
            renderRow.run();
        }

        JSplitPane split = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(tbl),
                new JScrollPane(detailArea)
        );
        split.setResizeWeight(0.42);
        split.setDividerLocation(190);
        dialog.add(split, BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        if (onOpenInHistory != null) {
            JButton openHistoryBtn = new JButton("Buka di Tab History (Terfilter)");
            openHistoryBtn.addActionListener(e -> {
                dialog.dispose();
                onOpenInHistory.run();
            });
            footer.add(openHistoryBtn);
        }
        JButton closeBtn = new JButton("Close");
        closeBtn.addActionListener(e -> dialog.dispose());
        footer.add(closeBtn);
        dialog.add(footer, BorderLayout.SOUTH);

        dialog.setSize(920, 560);
        dialog.setLocationRelativeTo(this);
        dialog.setVisible(true);
    }

    private void launchOhbrowFromDashboard() {
        launchOhbrowBtn.setEnabled(false);
        executor.submit(() -> {
            OhbrowLauncher.LaunchOutcome out = OhbrowLauncher.launch(
                    config.getOhbrowExePath(),
                    config.getBurpProxyUrl(),
                    config.getOhbrowDevice(),
                    config.getOhbrowStartUrl(),
                    config.isOhbrowStrictTls()
            );
            SwingUtilities.invokeLater(() -> {
                launchOhbrowBtn.setEnabled(true);
                if (!out.started()) {
                    JOptionPane.showMessageDialog(
                            this,
                            out.message(),
                            "Launch ohbrow Gagal",
                            JOptionPane.WARNING_MESSAGE
                    );
                }
            });
        });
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

    // ---------- Interactive Theme-Adaptive Java2D Severity Bar Chart (§4 #14 v2.1.1) ----------

    private static final class SeverityChartPanel extends JPanel {
        private static final String[] LABELS = {"Critical", "High", "Medium", "Low", "Info", "CLEAN"};
        private DashboardMetrics.SeverityBreakdown data = new DashboardMetrics.SeverityBreakdown(0, 0, 0, 0, 0, 0);
        private int hoveredRow = -1;
        private int lastStartY = 0;
        private int lastRowH = 24;

        SeverityChartPanel(Consumer<String> onRowClicked) {
            MouseAdapter adapter = new MouseAdapter() {
                @Override
                public void mouseMoved(MouseEvent e) {
                    int idx = hitTestRow(e.getY());
                    int count = idx >= 0 ? countForRow(idx) : 0;
                    int nextHover = count > 0 ? idx : -1;
                    if (nextHover != hoveredRow) {
                        hoveredRow = nextHover;
                        setCursor(nextHover >= 0 ? Cursor.getPredefinedCursor(Cursor.HAND_CURSOR) : Cursor.getDefaultCursor());
                        setToolTipText(nextHover >= 0
                                ? "Klik untuk melihat " + count + " item severity " + LABELS[nextHover]
                                : null);
                        repaint();
                    }
                }

                @Override
                public void mouseExited(MouseEvent e) {
                    if (hoveredRow != -1) {
                        hoveredRow = -1;
                        setCursor(Cursor.getDefaultCursor());
                        setToolTipText(null);
                        repaint();
                    }
                }

                @Override
                public void mouseClicked(MouseEvent e) {
                    int idx = hitTestRow(e.getY());
                    if (idx >= 0 && countForRow(idx) > 0 && onRowClicked != null) {
                        onRowClicked.accept(LABELS[idx]);
                    }
                }
            };
            addMouseListener(adapter);
            addMouseMotionListener(adapter);
        }

        void setBreakdown(DashboardMetrics.SeverityBreakdown breakdown) {
            this.data = breakdown == null ? new DashboardMetrics.SeverityBreakdown(0, 0, 0, 0, 0, 0) : breakdown;
            repaint();
        }

        private int countForRow(int idx) {
            return switch (idx) {
                case 0 -> data.critical();
                case 1 -> data.high();
                case 2 -> data.medium();
                case 3 -> data.low();
                case 4 -> data.info();
                case 5 -> data.clean();
                default -> 0;
            };
        }

        private int hitTestRow(int mouseY) {
            if (mouseY < lastStartY || lastRowH <= 0) {
                return -1;
            }
            int idx = (mouseY - lastStartY) / lastRowH;
            return (idx >= 0 && idx < LABELS.length) ? idx : -1;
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
                Color hoverBg = dark ? new Color(255, 255, 255, 22) : new Color(0, 0, 0, 14);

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
                int rowH = Math.max(22, availH / LABELS.length);
                int barH = Math.max(12, rowH - 10);
                this.lastStartY = y;
                this.lastRowH = rowH;

                int labelW = 68;
                int countW = 72;
                int barMaxW = Math.max(40, availW - labelW - countW - 12);

                int maxVal = data.maxBucket();
                int total = data.total();
                g2.setFont(getFont().deriveFont(Font.BOLD, 12f));
                FontMetrics fm = g2.getFontMetrics();

                for (int i = 0; i < LABELS.length; i++) {
                    int rowY = y + i * rowH;
                    if (i == hoveredRow && counts[i] > 0) {
                        g2.setColor(hoverBg);
                        g2.fillRoundRect(x - 6, rowY - 3, availW + 12, barH + 6, 8, 8);
                    }
                    int textY = rowY + ((barH + fm.getAscent() - fm.getDescent()) / 2);

                    g2.setColor(fg);
                    g2.drawString(LABELS[i], x, textY);

                    int barX = x + labelW;
                    g2.setColor(trackColor);
                    g2.fillRoundRect(barX, rowY, barMaxW, barH, 6, 6);

                    if (counts[i] > 0) {
                        int fillW = Math.max(6, (int) Math.round((counts[i] / (double) maxVal) * barMaxW));
                        g2.setColor(i == hoveredRow ? barColors[i].brighter() : barColors[i]);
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

    // ---------- Interactive Theme-Adaptive Java2D Top Categories Chart (§4 #14 v2.1.1) ----------

    private static final class CategoryChartPanel extends JPanel {
        private List<DashboardMetrics.CategoryCount> categories = List.of();
        private int hoveredRow = -1;
        private int lastStartY = 0;
        private int lastRowH = 28;

        CategoryChartPanel(Consumer<DashboardMetrics.CategoryCount> onCategoryClicked) {
            MouseAdapter adapter = new MouseAdapter() {
                @Override
                public void mouseMoved(MouseEvent e) {
                    int idx = hitTestRow(e.getY());
                    if (idx != hoveredRow) {
                        hoveredRow = idx;
                        if (idx >= 0) {
                            DashboardMetrics.CategoryCount c = categories.get(idx);
                            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
                            setToolTipText("Klik untuk lihat " + c.count() + " temuan "
                                    + c.rule().ruleId() + " (" + c.rule().cweId() + ") — " + c.rule().shortDescription());
                        } else {
                            setCursor(Cursor.getDefaultCursor());
                            setToolTipText(null);
                        }
                        repaint();
                    }
                }

                @Override
                public void mouseExited(MouseEvent e) {
                    if (hoveredRow != -1) {
                        hoveredRow = -1;
                        setCursor(Cursor.getDefaultCursor());
                        setToolTipText(null);
                        repaint();
                    }
                }

                @Override
                public void mouseClicked(MouseEvent e) {
                    int idx = hitTestRow(e.getY());
                    if (idx >= 0 && onCategoryClicked != null) {
                        onCategoryClicked.accept(categories.get(idx));
                    }
                }
            };
            addMouseListener(adapter);
            addMouseMotionListener(adapter);
        }

        void setCategories(List<DashboardMetrics.CategoryCount> categories) {
            this.categories = categories == null ? List.of() : categories;
            this.hoveredRow = -1;
            repaint();
        }

        private int hitTestRow(int mouseY) {
            if (categories.isEmpty() || mouseY < lastStartY || lastRowH <= 0) {
                return -1;
            }
            int rows = Math.min(categories.size(), DashboardMetrics.MAX_TOP_CATEGORIES);
            int idx = (mouseY - lastStartY) / lastRowH;
            return (idx >= 0 && idx < rows) ? idx : -1;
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
                Color barHover = dark ? new Color(165, 180, 252) : new Color(99, 102, 241);
                Color hoverBg = dark ? new Color(255, 255, 255, 22) : new Color(0, 0, 0, 14);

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
                this.lastStartY = y;
                this.lastRowH = rowH;

                int labelW = Math.min(195, availW / 2);
                int countW = 36;
                int barMaxW = Math.max(40, availW - labelW - countW - 12);

                int maxCount = Math.max(1, categories.get(0).count());
                g2.setFont(getFont().deriveFont(Font.PLAIN, 11.5f));
                FontMetrics fm = g2.getFontMetrics();

                for (int i = 0; i < rows; i++) {
                    DashboardMetrics.CategoryCount item = categories.get(i);
                    int rowY = y + i * rowH;
                    if (i == hoveredRow) {
                        g2.setColor(hoverBg);
                        g2.fillRoundRect(x - 6, rowY - 3, availW + 12, barH + 6, 8, 8);
                    }
                    int textY = rowY + ((barH + fm.getAscent() - fm.getDescent()) / 2);

                    String label = item.rule().ruleId() + " (" + item.rule().cweId() + ")";
                    if (fm.stringWidth(label) > labelW - 6) {
                        label = item.rule().ruleId();
                    }
                    g2.setColor(fg);
                    g2.setFont(getFont().deriveFont(i == hoveredRow ? Font.BOLD : Font.PLAIN, 11.5f));
                    g2.drawString(label, x, textY);

                    int barX = x + labelW;
                    g2.setColor(trackColor);
                    g2.fillRoundRect(barX, rowY, barMaxW, barH, 6, 6);

                    int fillW = Math.max(6, (int) Math.round((item.count() / (double) maxCount) * barMaxW));
                    g2.setColor(i == hoveredRow ? barHover : barColor);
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

    // ---------- Table Models ----------

    private static final class HostTableModel extends AbstractTableModel {
        private static final String[] COLS = {"Host", "Non-CLEAN Findings", "Critical / High"};
        private List<DashboardMetrics.HostCount> rows = List.of();

        void setRows(List<DashboardMetrics.HostCount> newRows) {
            this.rows = newRows == null ? List.of() : newRows;
            fireTableDataChanged();
        }

        DashboardMetrics.HostCount getRowAt(int idx) {
            return (idx >= 0 && idx < rows.size()) ? rows.get(idx) : null;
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

    private static final class DrillDownTableModel extends AbstractTableModel {
        private static final String[] COLS = {"Waktu", "Method", "URL", "Risk", "Conf", "Vulnerability", "Status"};
        private final List<FindingRecord> rows;

        DrillDownTableModel(List<FindingRecord> rows) {
            this.rows = rows == null ? List.of() : rows;
        }

        FindingRecord getAt(int idx) {
            return (idx >= 0 && idx < rows.size()) ? rows.get(idx) : null;
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLS.length; }
        @Override public String getColumnName(int column) { return COLS[column]; }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            FindingRecord r = rows.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> r.formattedTime();
                case 1 -> r.method();
                case 2 -> r.url();
                case 3 -> r.risk();
                case 4 -> r.confidence() >= 0 ? r.confidence() + "%" : "-";
                case 5 -> r.vuln();
                case 6 -> r.status().displayName();
                default -> "";
            };
        }
    }
}
