package burp.ui;

import burp.core.HeaderSecurityComparator;
import burp.core.RepeaterRequestPreparer;
import burp.model.FindingRecord;
import burp.model.FindingStore;
import burp.model.VulnCatalog;
import burp.report.ReportExporter;
import burp.scanner.SafeRemediationChecker;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.io.File;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;

/**
 * History Panel UI (Features #4 + #5 — BurpAI Pro v2.1):
 * Filterable & sortable findings table, triage actions, 3-tab detail viewer,
 * and 1-click async Report Exporter (HTML, Markdown, CSV, SARIF 2.1.0, JSON).
 */
public final class HistoryPanel extends JPanel {
    private static final String[] COLUMNS = {
            "Waktu", "Method", "URL", "Risk", "Conf", "Vuln", "Status", "Cache"
    };
    private static final DateTimeFormatter FILE_TS_FMT = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");

    public interface RepeaterSender {
        boolean hasLiveRequest(String findingId);
        boolean sendToRepeater(String findingId, String tabName, boolean includeAuthHeaders);
    }

    public interface RemediationReChecker {
        boolean hasLiveRequest(String findingId);
        void executeReCheckAsync(
                String findingId,
                String beforeSanitizedResponse,
                boolean includeAuthHeaders,
                Consumer<SafeRemediationChecker.ReCheckResult> onComplete
        );
    }

    private final FindingStore store;
    private final String projectName;
    private final ExecutorService ioExecutor;
    private final RepeaterSender repeaterSender;
    private final RemediationReChecker remediationReChecker;
    private final HistoryTableModel tableModel;
    private final JTable table;
    private final TableRowSorter<HistoryTableModel> sorter;

    private final JTextField searchField;
    private final JComboBox<String> riskFilterCombo;
    private final JComboBox<String> categoryFilterCombo;
    private final JComboBox<String> statusFilterCombo;
    private final JCheckBox hideCleanCheck;
    private final JLabel countLabel;

    private final JTextArea analysisArea;
    private final JTextArea httpArea;
    private final JTextArea thinkingArea;
    private final JButton reviewedBtn;
    private final JButton fpBtn;
    private final JButton fixedBtn;
    private final JButton resetNewBtn;
    private final JButton openRepeaterBtn;
    private final JButton reCheckBtn;

    public HistoryPanel(
            FindingStore store,
            String projectName,
            ExecutorService ioExecutor,
            RepeaterSender repeaterSender,
            RemediationReChecker remediationReChecker
    ) {
        this.store = store;
        this.projectName = (projectName == null || projectName.isBlank()) ? "BurpAI Project" : projectName;
        this.ioExecutor = ioExecutor;
        this.repeaterSender = repeaterSender;
        this.remediationReChecker = remediationReChecker;
        this.tableModel = new HistoryTableModel();

        setLayout(new BorderLayout(8, 8));
        setBorder(new EmptyBorder(10, 12, 10, 12));

        // Top Filter & Export Toolbar
        JPanel topBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        topBar.add(new JLabel("Search:"));
        searchField = new JTextField(20);
        topBar.add(searchField);

        topBar.add(new JLabel("Risk:"));
        riskFilterCombo = new JComboBox<>(new String[]{"All", "Critical", "High", "Medium", "Low", "Info", "CLEAN"});
        topBar.add(riskFilterCombo);

        topBar.add(new JLabel("Category:"));
        List<String> catOptions = new ArrayList<>();
        catOptions.add("All");
        for (VulnCatalog c : VulnCatalog.values()) {
            catOptions.add(c.ruleId());
        }
        categoryFilterCombo = new JComboBox<>(catOptions.toArray(new String[0]));
        topBar.add(categoryFilterCombo);

        topBar.add(new JLabel("Status:"));
        statusFilterCombo = new JComboBox<>(new String[]{"All", "New", "Reviewed", "False Positive", "Fixed"});
        topBar.add(statusFilterCombo);

        hideCleanCheck = new JCheckBox("Hide CLEAN", false);
        topBar.add(hideCleanCheck);

        JButton exportBtn = new JButton("Export Report...");
        exportBtn.addActionListener(e -> openExportDialog());
        topBar.add(exportBtn);

        JButton purgeBtn = new JButton("Purge History");
        purgeBtn.addActionListener(e -> confirmAndPurge());
        topBar.add(purgeBtn);

        countLabel = new JLabel("Total: 0");
        countLabel.setFont(countLabel.getFont().deriveFont(Font.BOLD));
        topBar.add(countLabel);

        add(topBar, BorderLayout.NORTH);

        // Table
        table = new JTable(tableModel);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoCreateRowSorter(false);
        sorter = new TableRowSorter<>(tableModel);
        table.setRowSorter(sorter);
        configureColumnWidths();
        table.getColumnModel().getColumn(3).setCellRenderer(new RiskBadgeRenderer());

        JScrollPane tableScroll = new JScrollPane(table);

        // Bottom Detail Panel + Triage Toolbar
        JPanel detailContainer = new JPanel(new BorderLayout(6, 6));

        JPanel triageBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        triageBar.add(new JLabel("Triage:"));
        reviewedBtn = new JButton("Mark Reviewed");
        fpBtn = new JButton("False Positive");
        fixedBtn = new JButton("Mark Fixed");
        resetNewBtn = new JButton("Reset New");
        openRepeaterBtn = new JButton("Open in Repeater...");
        reCheckBtn = new JButton("Re-Check Fix...");

        reviewedBtn.addActionListener(e -> updateSelectedStatus(FindingRecord.Status.REVIEWED));
        fpBtn.addActionListener(e -> updateSelectedStatus(FindingRecord.Status.FALSE_POSITIVE));
        fixedBtn.addActionListener(e -> updateSelectedStatus(FindingRecord.Status.FIXED));
        resetNewBtn.addActionListener(e -> updateSelectedStatus(FindingRecord.Status.NEW));
        openRepeaterBtn.addActionListener(e -> openSelectedInRepeaterDialog());
        reCheckBtn.addActionListener(e -> openRemediationReCheckDialog());

        triageBar.add(reviewedBtn);
        triageBar.add(fpBtn);
        triageBar.add(fixedBtn);
        triageBar.add(resetNewBtn);
        triageBar.add(new JSeparator(SwingConstants.VERTICAL));
        triageBar.add(openRepeaterBtn);
        triageBar.add(reCheckBtn);
        setTriageButtonsEnabled(false);

        detailContainer.add(triageBar, BorderLayout.NORTH);

        analysisArea = createDetailArea();
        httpArea = createDetailArea();
        thinkingArea = createDetailArea();

        JTabbedPane detailTabs = new JTabbedPane();
        detailTabs.addTab("Analysis & Remediation", new JScrollPane(analysisArea));
        detailTabs.addTab("Sanitized HTTP", new JScrollPane(httpArea));
        detailTabs.addTab("Thinking Trace", new JScrollPane(thinkingArea));
        detailContainer.add(detailTabs, BorderLayout.CENTER);

        JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailContainer);
        splitPane.setResizeWeight(0.48);
        splitPane.setDividerLocation(260);
        add(splitPane, BorderLayout.CENTER);

        // Listeners
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                renderSelectedDetail();
            }
        });

        DocumentListener searchListener = new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { applyFilters(); }
            @Override public void removeUpdate(DocumentEvent e) { applyFilters(); }
            @Override public void changedUpdate(DocumentEvent e) { applyFilters(); }
        };
        searchField.getDocument().addDocumentListener(searchListener);
        riskFilterCombo.addActionListener(e -> applyFilters());
        categoryFilterCombo.addActionListener(e -> applyFilters());
        statusFilterCombo.addActionListener(e -> applyFilters());
        hideCleanCheck.addActionListener(e -> applyFilters());

        store.addChangeListener(() -> SwingUtilities.invokeLater(this::refreshFromStore));
        refreshFromStore();
    }

    private void openExportDialog() {
        List<FindingRecord> all = store.snapshot();
        if (all.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Belum ada riwayat analisis untuk diekspor.", "Export Report", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        List<FindingRecord> nonClean = all.stream().filter(r -> !r.isClean()).toList();
        List<FindingRecord> visible = getVisibleFilteredRecords();

        JComboBox<ReportExporter.Format> formatCombo = new JComboBox<>(ReportExporter.Format.values());
        JComboBox<String> scopeCombo = new JComboBox<>(new String[]{
                "Non-CLEAN Findings (" + nonClean.size() + ")",
                "Currently Filtered Rows (" + visible.size() + ")",
                "All Records Including CLEAN (" + all.size() + ")"
        });

        JPanel panel = new JPanel(new GridLayout(0, 2, 8, 8));
        panel.add(new JLabel("Report Format:"));
        panel.add(formatCombo);
        panel.add(new JLabel("Data Scope:"));
        panel.add(scopeCombo);

        int option = JOptionPane.showConfirmDialog(
                this, panel, "Export BurpAI Pro Report", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE
        );
        if (option != JOptionPane.OK_OPTION) {
            return;
        }

        ReportExporter.Format format = (ReportExporter.Format) formatCombo.getSelectedItem();
        if (format == null) {
            return;
        }
        int scopeIdx = scopeCombo.getSelectedIndex();
        List<FindingRecord> targetRecords = switch (scopeIdx) {
            case 1 -> visible;
            case 2 -> all;
            default -> nonClean;
        };

        if (targetRecords.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Tidak ada item pada scope yang dipilih.", "Export Report", JOptionPane.WARNING_MESSAGE);
            return;
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Simpan " + format.displayName());
        chooser.setFileFilter(new FileNameExtensionFilter(format.displayName(), format.extension()));
        String defaultName = "burpai-report-" + FILE_TS_FMT.format(LocalDateTime.now()) + "." + format.extension();
        chooser.setSelectedFile(new File(defaultName));

        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File chosen = chooser.getSelectedFile();
        String pathStr = chosen.getAbsolutePath();
        String expectedExt = "." + format.extension();
        if (!pathStr.toLowerCase(Locale.ROOT).endsWith(expectedExt)) {
            chosen = new File(pathStr + expectedExt);
        }
        Path targetPath = chosen.toPath();
        List<FindingRecord> immutableRecords = List.copyOf(targetRecords);

        ioExecutor.submit(() -> {
            try {
                ReportExporter.exportToFile(format, immutableRecords, projectName, targetPath);
                store.markExported();
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this,
                        "Report berhasil diekspor (" + immutableRecords.size() + " record):\n" + targetPath,
                        "Export Berhasil",
                        JOptionPane.INFORMATION_MESSAGE
                ));
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this,
                        "Gagal mengekspor report:\n" + ex.getMessage(),
                        "Export Error",
                        JOptionPane.ERROR_MESSAGE
                ));
            }
        });
    }

    private List<FindingRecord> getVisibleFilteredRecords() {
        List<FindingRecord> visible = new ArrayList<>(table.getRowCount());
        for (int viewRow = 0; viewRow < table.getRowCount(); viewRow++) {
            int modelRow = table.convertRowIndexToModel(viewRow);
            FindingRecord rec = tableModel.getRecordAt(modelRow);
            if (rec != null) {
                visible.add(rec);
            }
        }
        return visible;
    }

    private void configureColumnWidths() {
        int[] widths = {78, 66, 340, 78, 56, 210, 96, 68};
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
    }

    private JTextArea createDetailArea() {
        JTextArea area = new JTextArea();
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, Math.max(12, area.getFont().getSize())));
        return area;
    }

    private void refreshFromStore() {
        FindingRecord previouslySelected = getSelectedRecord();
        String selectedId = previouslySelected != null ? previouslySelected.id() : null;

        List<FindingRecord> items = store.snapshot();
        tableModel.setItems(items);
        applyFilters();

        if (selectedId != null) {
            for (int modelRow = 0; modelRow < items.size(); modelRow++) {
                if (selectedId.equals(items.get(modelRow).id())) {
                    int viewRow = table.convertRowIndexToView(modelRow);
                    if (viewRow >= 0) {
                        table.setRowSelectionInterval(viewRow, viewRow);
                    }
                    break;
                }
            }
        }
        renderSelectedDetail();
    }

    public void filterByCategory(VulnCatalog rule) {
        searchField.setText("");
        riskFilterCombo.setSelectedItem("All");
        statusFilterCombo.setSelectedItem("All");
        hideCleanCheck.setSelected(true);
        categoryFilterCombo.setSelectedItem(rule == null ? "All" : rule.ruleId());
        applyFilters();
        selectFirstVisibleRow();
    }

    public void filterByRisk(String risk) {
        searchField.setText("");
        categoryFilterCombo.setSelectedItem("All");
        statusFilterCombo.setSelectedItem("All");
        hideCleanCheck.setSelected(false);
        riskFilterCombo.setSelectedItem(risk == null ? "All" : risk);
        applyFilters();
        selectFirstVisibleRow();
    }

    public void filterByHost(String host) {
        categoryFilterCombo.setSelectedItem("All");
        riskFilterCombo.setSelectedItem("All");
        statusFilterCombo.setSelectedItem("All");
        hideCleanCheck.setSelected(true);
        searchField.setText(host == null ? "" : host);
        applyFilters();
        selectFirstVisibleRow();
    }

    private void selectFirstVisibleRow() {
        if (table.getRowCount() > 0) {
            table.setRowSelectionInterval(0, 0);
        }
        renderSelectedDetail();
    }

    private void applyFilters() {
        String query = searchField.getText() == null ? "" : searchField.getText().trim().toLowerCase(Locale.ROOT);
        String riskFilter = String.valueOf(riskFilterCombo.getSelectedItem());
        String categoryFilter = String.valueOf(categoryFilterCombo.getSelectedItem());
        String statusFilter = String.valueOf(statusFilterCombo.getSelectedItem());
        boolean hideClean = hideCleanCheck.isSelected();

        sorter.setRowFilter(new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends HistoryTableModel, ? extends Integer> entry) {
                FindingRecord r = entry.getModel().getRecordAt(entry.getIdentifier());
                if (r == null) {
                    return false;
                }
                if (hideClean && r.isClean()) {
                    return false;
                }
                if (!"All".equals(riskFilter) && !r.risk().equalsIgnoreCase(riskFilter)) {
                    return false;
                }
                if (!"All".equals(categoryFilter)) {
                    if (r.isClean()) {
                        return false;
                    }
                    VulnCatalog classified = VulnCatalog.classify(r.vuln(), r.evidence());
                    if (!classified.ruleId().equalsIgnoreCase(categoryFilter)) {
                        return false;
                    }
                }
                if (!"All".equals(statusFilter) && !r.status().displayName().equalsIgnoreCase(statusFilter)) {
                    return false;
                }
                if (!query.isEmpty()) {
                    String hay = (r.method() + " " + r.url() + " " + r.host() + " " + r.vuln() + " " + r.evidence())
                            .toLowerCase(Locale.ROOT);
                    return hay.contains(query);
                }
                return true;
            }
        });

        int visible = table.getRowCount();
        int total = tableModel.getRowCount();
        int nonClean = store.countNonClean();
        countLabel.setText(String.format("Showing: %d/%d | Findings: %d", visible, total, nonClean));
    }

    private FindingRecord getSelectedRecord() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            return null;
        }
        int modelRow = table.convertRowIndexToModel(viewRow);
        return tableModel.getRecordAt(modelRow);
    }

    private void renderSelectedDetail() {
        FindingRecord r = getSelectedRecord();
        if (r == null) {
            setTriageButtonsEnabled(false);
            analysisArea.setText("Pilih satu baris temuan pada tabel di atas untuk melihat detail analisis, bukti, dan rekomendasi perbaikan.");
            httpArea.setText("");
            thinkingArea.setText("");
            return;
        }

        setTriageButtonsEnabled(true);

        String confStr = r.confidence() >= 0 ? r.confidence() + "%" : "N/A";
        String riskDetail = r.downgradedToInfo()
                ? r.risk() + " (downgraded dari " + r.originalRisk() + " — Confidence di bawah threshold)"
                : r.risk();
        StringBuilder analysis = new StringBuilder();
        analysis.append("=== METADATA ===\n")
                .append("Waktu       : ").append(r.formattedFullTimestamp())
                .append(r.restored() ? " [RESTORED]" : "").append('\n')
                .append("Target      : ").append(r.method()).append(' ').append(r.url()).append('\n')
                .append("Risk / Conf : ").append(riskDetail).append(" | Confidence: ").append(confStr).append('\n')
                .append("Vulnerability: ").append(r.vuln()).append('\n')
                .append("Status      : ").append(r.status().displayName()).append('\n')
                .append("Provider    : ").append(r.provider()).append(" / ").append(r.model())
                .append(" | Cache: ").append(r.fromCache() ? "HIT" : "MISS")
                .append(" | Latency: ").append(r.latencyMs()).append("ms")
                .append(" | FP: ").append(r.fingerprintShort()).append("\n\n");

        if (!r.evidence().isBlank() || !r.remediation().isBlank() || !r.verification().isBlank()) {
            analysis.append("=== BUKTI / EVIDENCE ===\n").append(r.evidence().isBlank() ? "-" : r.evidence()).append("\n\n")
                    .append("=== REKOMENDASI PERBAIKAN (FIX) ===\n").append(r.remediation().isBlank() ? "-" : r.remediation()).append("\n\n")
                    .append("=== VERIFIKASI AMAN ===\n").append(r.verification().isBlank() ? "-" : r.verification());
        } else {
            analysis.append("=== HASIL ANALISIS ===\n").append(r.rawResultText());
        }
        analysisArea.setText(analysis.toString());
        analysisArea.setCaretPosition(0);

        StringBuilder http = new StringBuilder();
        if (!r.sanitizedRequest().isBlank()) {
            http.append("=== SANITIZED REQUEST (Secrets Masked) ===\n")
                    .append(r.sanitizedRequest()).append("\n\n");
        }
        if (!r.sanitizedResponse().isBlank()) {
            http.append("=== SANITIZED RESPONSE (Secrets Masked) ===\n")
                    .append(r.sanitizedResponse());
        }
        httpArea.setText(http.isEmpty() ? "(Tidak ada snapshot HTTP tersimpan)" : http.toString());
        httpArea.setCaretPosition(0);

        thinkingArea.setText(
                r.reasoningTrace().isBlank()
                        ? "(Tidak ada NVIDIA Thinking Trace untuk entri ini — aktifkan NVIDIA Thinking Mode di Settings untuk Manual Analyze.)"
                        : r.reasoningTrace()
        );
        thinkingArea.setCaretPosition(0);
    }

    private void updateSelectedStatus(FindingRecord.Status newStatus) {
        FindingRecord r = getSelectedRecord();
        if (r != null) {
            store.updateStatus(r.id(), newStatus);
        }
    }

    private void setTriageButtonsEnabled(boolean enabled) {
        reviewedBtn.setEnabled(enabled);
        fpBtn.setEnabled(enabled);
        fixedBtn.setEnabled(enabled);
        resetNewBtn.setEnabled(enabled);
        openRepeaterBtn.setEnabled(enabled && repeaterSender != null);
        reCheckBtn.setEnabled(enabled && remediationReChecker != null);
    }

    private void openSelectedInRepeaterDialog() {
        FindingRecord r = getSelectedRecord();
        if (r == null || repeaterSender == null) {
            return;
        }
        if (!repeaterSender.hasLiveRequest(r.id())) {
            int copyChoice = JOptionPane.showConfirmDialog(
                    this,
                    "Request asli tidak tersedia di RAM (misalnya temuan hasil [RESTORED] dari findings.jsonl — "
                            + "credential asli sengaja tidak disimpan ke disk demi keamanan).\n\n"
                            + "Salin Sanitized Request ke clipboard?",
                    "Live Request Tidak Tersedia",
                    JOptionPane.YES_NO_OPTION,
                    JOptionPane.INFORMATION_MESSAGE
            );
            if (copyChoice == JOptionPane.YES_OPTION && !r.sanitizedRequest().isBlank()) {
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(r.sanitizedRequest()), null);
            }
            return;
        }

        JTextField tabNameField = new JTextField(
                RepeaterRequestPreparer.buildTabName(r.method(), r.normalizedPath()), 32
        );
        JCheckBox includeAuthCheck = new JCheckBox(
                "Sertakan header autentikasi sesi asli (Authorization, Cookie, X-API-Key)",
                true
        );
        JTextArea diffPreview = new JTextArea(16, 72);
        diffPreview.setEditable(false);
        diffPreview.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        diffPreview.setText(RepeaterRequestPreparer.buildDiffPreview(r.sanitizedRequest(), true));
        diffPreview.setCaretPosition(0);

        includeAuthCheck.addActionListener(e -> {
            diffPreview.setText(RepeaterRequestPreparer.buildDiffPreview(
                    r.sanitizedRequest(), includeAuthCheck.isSelected()
            ));
            diffPreview.setCaretPosition(0);
        });

        JPanel top = new JPanel(new GridLayout(0, 1, 4, 4));
        JPanel nameRow = new JPanel(new BorderLayout(6, 0));
        nameRow.add(new JLabel("Repeater Tab Name:"), BorderLayout.WEST);
        nameRow.add(tabNameField, BorderLayout.CENTER);
        top.add(nameRow);
        top.add(includeAuthCheck);

        JPanel dialogPanel = new JPanel(new BorderLayout(8, 8));
        dialogPanel.add(top, BorderLayout.NORTH);
        dialogPanel.add(new JScrollPane(diffPreview), BorderLayout.CENTER);

        int option = JOptionPane.showConfirmDialog(
                this,
                dialogPanel,
                "Open in Repeater — Pratinjau Header & Auth",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE
        );
        if (option == JOptionPane.OK_OPTION) {
            String tabName = tabNameField.getText().trim();
            if (tabName.isEmpty()) {
                tabName = RepeaterRequestPreparer.buildTabName(r.method(), r.normalizedPath());
            }
            boolean sent = repeaterSender.sendToRepeater(r.id(), tabName, includeAuthCheck.isSelected());
            if (sent) {
                JOptionPane.showMessageDialog(
                        this,
                        "Request dibuka di Burp Repeater pada tab: " + tabName
                                + (includeAuthCheck.isSelected() ? " (dengan header auth asli)." : " (header auth dihapus)."),
                        "Sent to Repeater",
                        JOptionPane.INFORMATION_MESSAGE
                );
            }
        }
    }

    private void openRemediationReCheckDialog() {
        FindingRecord r = getSelectedRecord();
        if (r == null || remediationReChecker == null) {
            return;
        }
        if (!remediationReChecker.hasLiveRequest(r.id())) {
            JOptionPane.showMessageDialog(
                    this,
                    "Live HttpRequest tidak tersedia di RAM untuk temuan ini (misalnya temuan hasil [RESTORED] "
                            + "dari findings.jsonl). Kirim ulang request dari Proxy/Repeater terlebih dahulu untuk Re-Check.",
                    "Live Request Tidak Tersedia",
                    JOptionPane.INFORMATION_MESSAGE
            );
            return;
        }

        Window owner = SwingUtilities.getWindowAncestor(this);
        JDialog dialog = new JDialog(owner, "Guided Remediation Re-Check — Konfirmasi Pengiriman Ulang", Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setLayout(new BorderLayout(10, 10));
        ((JComponent) dialog.getContentPane()).setBorder(new EmptyBorder(12, 14, 12, 14));

        JPanel topInfo = new JPanel(new GridLayout(0, 1, 4, 4));
        JLabel targetLabel = new JLabel("Target: " + r.method() + " " + r.url());
        targetLabel.setFont(targetLabel.getFont().deriveFont(Font.BOLD));
        topInfo.add(targetLabel);
        topInfo.add(new JLabel("Mode: Non-destruktif (kirim ulang request asli apa adanya tanpa payload serangan, bandingkan header keamanan Before vs After)."));

        if (HeaderSecurityComparator.isStateChangingMethod(r.method())) {
            JLabel warnLabel = new JLabel(
                    "PERHATIAN: Method " + r.method() + " bersifat state-changing — pastikan aman untuk dikirim ulang di target lab/authorized!"
            );
            warnLabel.setForeground(new Color(195, 90, 0));
            warnLabel.setFont(warnLabel.getFont().deriveFont(Font.BOLD));
            topInfo.add(warnLabel);
        }

        JCheckBox includeAuthCheck = new JCheckBox(
                "Sertakan header auth sesi aktif (Authorization, Cookie, X-API-Key)",
                true
        );
        topInfo.add(includeAuthCheck);
        dialog.add(topInfo, BorderLayout.NORTH);

        // Center split: Left = headers to compare, Right = masked request header preview
        StringBuilder headersList = new StringBuilder("Daftar header & atribut keamanan yang akan dibandingkan (Before vs After):\n\n");
        for (String h : HeaderSecurityComparator.comparedHeaderNames()) {
            headersList.append("  • ").append(h).append('\n');
        }
        JTextArea headersArea = new JTextArea(headersList.toString(), 12, 34);
        headersArea.setEditable(false);
        headersArea.setLineWrap(true);
        headersArea.setWrapStyleWord(true);
        headersArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

        JTextArea previewArea = new JTextArea(12, 48);
        previewArea.setEditable(false);
        previewArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        previewArea.setText(RepeaterRequestPreparer.buildDiffPreview(r.sanitizedRequest(), true));
        previewArea.setCaretPosition(0);

        includeAuthCheck.addActionListener(e -> {
            previewArea.setText(RepeaterRequestPreparer.buildDiffPreview(
                    r.sanitizedRequest(), includeAuthCheck.isSelected()
            ));
            previewArea.setCaretPosition(0);
        });

        JSplitPane centerSplit = new JSplitPane(
                JSplitPane.HORIZONTAL_SPLIT,
                new JScrollPane(headersArea),
                new JScrollPane(previewArea)
        );
        centerSplit.setResizeWeight(0.42);
        dialog.add(centerSplit, BorderLayout.CENTER);

        // Bottom mandatory confirmation gate (§4 #11 v2.1.1)
        JPanel bottomPanel = new JPanel(new BorderLayout(8, 8));
        JCheckBox ackCheck = new JCheckBox(
                "Saya paham request ini akan dikirim ulang ke target authorized untuk verifikasi hardening."
        );
        ackCheck.setFont(ackCheck.getFont().deriveFont(Font.BOLD));

        JButton sendBtn = new JButton("Send Re-Check");
        sendBtn.setEnabled(false); // Disabled until explicit acknowledgment checkbox is ticked
        JButton cancelBtn = new JButton("Cancel");

        ackCheck.addActionListener(e -> sendBtn.setEnabled(ackCheck.isSelected()));

        final boolean[] confirmed = {false};
        sendBtn.addActionListener(e -> {
            confirmed[0] = true;
            dialog.dispose();
        });
        cancelBtn.addActionListener(e -> dialog.dispose());

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        btnRow.add(cancelBtn);
        btnRow.add(sendBtn);

        bottomPanel.add(ackCheck, BorderLayout.NORTH);
        bottomPanel.add(btnRow, BorderLayout.SOUTH);
        dialog.add(bottomPanel, BorderLayout.SOUTH);

        dialog.pack();
        dialog.setSize(Math.max(820, dialog.getWidth()), Math.max(460, dialog.getHeight()));
        dialog.setLocationRelativeTo(this);
        dialog.setVisible(true);

        if (!confirmed[0]) {
            return;
        }

        boolean includeAuth = includeAuthCheck.isSelected();
        String findingId = r.id();
        String beforeResp = r.sanitizedResponse();
        reCheckBtn.setEnabled(false);
        reCheckBtn.setText("Re-Checking...");

        remediationReChecker.executeReCheckAsync(findingId, beforeResp, includeAuth, result ->
                SwingUtilities.invokeLater(() -> {
                    reCheckBtn.setText("Re-Check Fix...");
                    reCheckBtn.setEnabled(getSelectedRecord() != null);
                    showReCheckResultDialog(findingId, result);
                })
        );
    }

    private void showReCheckResultDialog(String findingId, SafeRemediationChecker.ReCheckResult result) {
        if (result == null || !result.success()) {
            String err = result == null ? "Unknown error" : result.errorMessage();
            JOptionPane.showMessageDialog(
                    this,
                    "Remediation Re-Check gagal:\n" + err,
                    "Re-Check Gagal",
                    JOptionPane.ERROR_MESSAGE
            );
            return;
        }

        JTextArea reportArea = new JTextArea(result.formattedReport(), 24, 86);
        reportArea.setEditable(false);
        reportArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        reportArea.setCaretPosition(0);

        JTextArea afterRespArea = new JTextArea(result.sanitizedAfterResponse(), 24, 86);
        afterRespArea.setEditable(false);
        afterRespArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        afterRespArea.setCaretPosition(0);

        JTabbedPane resultTabs = new JTabbedPane();
        resultTabs.addTab("Before vs After Comparison", new JScrollPane(reportArea));
        resultTabs.addTab("Latest Sanitized Response", new JScrollPane(afterRespArea));

        boolean improved = result.report() != null
                && result.report().outcome() == HeaderSecurityComparator.OverallOutcome.IMPROVED;
        if (improved) {
            Object[] options = {"Mark Finding as Fixed", "Close"};
            int choice = JOptionPane.showOptionDialog(
                    this,
                    resultTabs,
                    "Remediation Re-Check — IMPROVED",
                    JOptionPane.YES_NO_OPTION,
                    JOptionPane.INFORMATION_MESSAGE,
                    null,
                    options,
                    options[0]
            );
            if (choice == 0) {
                store.updateStatus(findingId, FindingRecord.Status.FIXED);
            }
        } else {
            JOptionPane.showMessageDialog(
                    this,
                    resultTabs,
                    "Remediation Re-Check — " + (result.report() != null ? result.report().outcome().name() : "DONE"),
                    JOptionPane.INFORMATION_MESSAGE
            );
        }
    }

    private void confirmAndPurge() {
        int total = store.size();
        if (total == 0) {
            return;
        }
        int choice = JOptionPane.showConfirmDialog(
                this,
                "Hapus semua " + total + " riwayat temuan (termasuk file findings.jsonl jika aktif)?",
                "Konfirmasi Purge History",
                JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE
        );
        if (choice == JOptionPane.YES_OPTION) {
            store.purgeAll();
        }
    }

    private static final class HistoryTableModel extends AbstractTableModel {
        private List<FindingRecord> items = List.of();

        void setItems(List<FindingRecord> newItems) {
            this.items = newItems == null ? List.of() : newItems;
            fireTableDataChanged();
        }

        FindingRecord getRecordAt(int row) {
            if (row < 0 || row >= items.size()) {
                return null;
            }
            return items.get(row);
        }

        @Override public int getRowCount() { return items.size(); }
        @Override public int getColumnCount() { return COLUMNS.length; }
        @Override public String getColumnName(int column) { return COLUMNS[column]; }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            FindingRecord r = items.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> r.formattedTime();
                case 1 -> r.method();
                case 2 -> r.url();
                case 3 -> r.risk();
                case 4 -> r.confidence() >= 0 ? r.confidence() + "%" : "-";
                case 5 -> r.vuln();
                case 6 -> r.status().displayName();
                case 7 -> r.fromCache() ? "HIT" : "LIVE";
                default -> "";
            };
        }
    }

    private static final class RiskBadgeRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(
                JTable tbl, Object value, boolean isSelected, boolean hasFocus, int row, int column
        ) {
            Component c = super.getTableCellRendererComponent(tbl, value, isSelected, hasFocus, row, column);
            setHorizontalAlignment(SwingConstants.CENTER);
            setFont(getFont().deriveFont(Font.BOLD));
            if (!isSelected) {
                String risk = value == null ? "" : value.toString();
                Color fg = switch (risk.toUpperCase(Locale.ROOT)) {
                    case "CRITICAL" -> new Color(220, 38, 38);
                    case "HIGH" -> new Color(234, 88, 12);
                    case "MEDIUM" -> new Color(202, 138, 4);
                    case "LOW" -> new Color(37, 99, 235);
                    case "CLEAN" -> new Color(22, 163, 74);
                    default -> UIManager.getColor("Table.foreground");
                };
                setForeground(fg);
            }
            return c;
        }
    }
}
