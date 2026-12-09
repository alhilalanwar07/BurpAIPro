package burp.ui;

import burp.core.ApiSurfaceExtractor;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.io.File;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;

/**
 * Passive API Surface, OpenAPI/Swagger & GraphQL Inventory Panel (Feature #12 — BurpAI Pro v2.1.1).
 * Uses a 400ms Swing coalescing timer so heavy Proxy browsing never saturates the Swing EDT.
 */
public final class InventoryPanel extends JPanel {
    private static final String[] COLUMNS = {
            "Host", "Kind", "Method", "Path / Parameter", "Hits", "Source", "Detail"
    };
    private static final DateTimeFormatter FILE_TS_FMT = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");
    private static final DateTimeFormatter FULL_TS_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private final ApiSurfaceExtractor extractor;
    private final String projectName;
    private final ExecutorService ioExecutor;
    private final InventoryTableModel tableModel;
    private final JTable table;
    private final TableRowSorter<InventoryTableModel> sorter;

    private final JTextField searchField;
    private final JComboBox<String> kindFilterCombo;
    private final JLabel statsLabel;
    private final JTextArea detailArea;
    private final Timer refreshCoalesceTimer;

    public InventoryPanel(
            ApiSurfaceExtractor extractor,
            String projectName,
            ExecutorService ioExecutor
    ) {
        this.extractor = extractor;
        this.projectName = (projectName == null || projectName.isBlank()) ? "BurpAI Project" : projectName;
        this.ioExecutor = ioExecutor;
        this.tableModel = new InventoryTableModel();

        setLayout(new BorderLayout(8, 8));
        setBorder(new EmptyBorder(10, 12, 10, 12));

        // Top toolbar
        JPanel topWrapper = new JPanel(new BorderLayout(6, 4));
        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        controls.add(new JLabel("Search:"));
        searchField = new JTextField(22);
        controls.add(searchField);

        controls.add(new JLabel("Kind:"));
        List<String> kindItems = new ArrayList<>();
        kindItems.add("All");
        for (ApiSurfaceExtractor.EntryKind k : ApiSurfaceExtractor.EntryKind.values()) {
            kindItems.add(k.displayName());
        }
        kindFilterCombo = new JComboBox<>(kindItems.toArray(new String[0]));
        controls.add(kindFilterCombo);

        JButton exportBtn = new JButton("Export Inventory...");
        exportBtn.addActionListener(e -> openExportDialog());
        controls.add(exportBtn);

        JButton clearBtn = new JButton("Clear Inventory");
        clearBtn.addActionListener(e -> confirmAndClear());
        controls.add(clearBtn);

        statsLabel = new JLabel(extractor.getStats().formatSummary());
        statsLabel.setFont(statsLabel.getFont().deriveFont(Font.BOLD));
        statsLabel.setBorder(new EmptyBorder(2, 6, 4, 6));

        topWrapper.add(controls, BorderLayout.NORTH);
        topWrapper.add(statsLabel, BorderLayout.SOUTH);
        add(topWrapper, BorderLayout.NORTH);

        // Table
        table = new JTable(tableModel);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoCreateRowSorter(false);
        sorter = new TableRowSorter<>(tableModel);
        table.setRowSorter(sorter);
        configureColumnWidths();
        table.getColumnModel().getColumn(1).setCellRenderer(new KindBadgeRenderer());

        // Detail pane
        detailArea = new JTextArea();
        detailArea.setEditable(false);
        detailArea.setLineWrap(true);
        detailArea.setWrapStyleWord(true);
        detailArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, Math.max(12, detailArea.getFont().getSize())));
        detailArea.setText("Browse target melalui Burp Proxy/Repeater untuk mengumpulkan API endpoints, parameter names, OpenAPI/Swagger specs, dan GraphQL endpoints secara pasif.");

        JSplitPane split = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(table),
                new JScrollPane(detailArea)
        );
        split.setResizeWeight(0.68);
        split.setDividerLocation(330);
        add(split, BorderLayout.CENTER);

        // Listeners
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                renderSelectedDetail();
            }
        });

        DocumentListener dl = new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { applyFilters(); }
            @Override public void removeUpdate(DocumentEvent e) { applyFilters(); }
            @Override public void changedUpdate(DocumentEvent e) { applyFilters(); }
        };
        searchField.getDocument().addDocumentListener(dl);
        kindFilterCombo.addActionListener(e -> applyFilters());

        refreshCoalesceTimer = new Timer(400, e -> refreshFromExtractor());
        refreshCoalesceTimer.setRepeats(false);

        extractor.addChangeListener(() -> SwingUtilities.invokeLater(() -> {
            if (!refreshCoalesceTimer.isRunning()) {
                refreshCoalesceTimer.restart();
            }
        }));
        refreshFromExtractor();
    }

    private void configureColumnWidths() {
        int[] widths = {170, 145, 62, 260, 48, 170, 260};
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
    }

    private void refreshFromExtractor() {
        ApiSurfaceExtractor.SurfaceEntry prev = getSelectedEntry();
        String prevKey = prev != null ? prev.key() : null;

        List<ApiSurfaceExtractor.SurfaceEntry> items = extractor.snapshot();
        tableModel.setItems(items);
        applyFilters();

        if (prevKey != null) {
            for (int i = 0; i < items.size(); i++) {
                if (prevKey.equals(items.get(i).key())) {
                    int viewRow = table.convertRowIndexToView(i);
                    if (viewRow >= 0) {
                        table.setRowSelectionInterval(viewRow, viewRow);
                    }
                    break;
                }
            }
        }
        statsLabel.setText(extractor.getStats().formatSummary());
        renderSelectedDetail();
    }

    private void applyFilters() {
        String query = searchField.getText() == null ? "" : searchField.getText().trim().toLowerCase(Locale.ROOT);
        String kindFilter = String.valueOf(kindFilterCombo.getSelectedItem());

        sorter.setRowFilter(new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends InventoryTableModel, ? extends Integer> entry) {
                ApiSurfaceExtractor.SurfaceEntry item = entry.getModel().getAt(entry.getIdentifier());
                if (item == null) {
                    return false;
                }
                if (!"All".equals(kindFilter) && !item.kind().displayName().equalsIgnoreCase(kindFilter)) {
                    return false;
                }
                if (!query.isEmpty()) {
                    String hay = (item.host() + " " + item.kind().displayName() + " " + item.method()
                            + " " + item.pathOrName() + " " + item.source() + " " + item.detail())
                            .toLowerCase(Locale.ROOT);
                    return hay.contains(query);
                }
                return true;
            }
        });
    }

    private ApiSurfaceExtractor.SurfaceEntry getSelectedEntry() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            return null;
        }
        int modelRow = table.convertRowIndexToModel(viewRow);
        return tableModel.getAt(modelRow);
    }

    private void renderSelectedDetail() {
        ApiSurfaceExtractor.SurfaceEntry e = getSelectedEntry();
        if (e == null) {
            return;
        }
        StringBuilder sb = new StringBuilder(512);
        sb.append("=== PASSIVE API SURFACE ENTRY ===\n")
                .append("Host       : ").append(e.host()).append('\n')
                .append("Kind       : ").append(e.kind().displayName()).append(" (").append(e.kind().name()).append(")\n")
                .append("Method     : ").append(e.method()).append('\n')
                .append("Path/Name  : ").append(e.pathOrName()).append('\n')
                .append("Source     : ").append(e.source()).append('\n')
                .append("Seen Count : ").append(e.seenCount()).append('\n')
                .append("First Seen : ").append(FULL_TS_FMT.format(Instant.ofEpochMilli(e.firstSeenMillis()))).append('\n')
                .append("Last Seen  : ").append(FULL_TS_FMT.format(Instant.ofEpochMilli(e.lastSeenMillis()))).append("\n\n")
                .append("=== DETAIL & HARDENING NOTE ===\n")
                .append(e.detail().isBlank() ? "-" : e.detail());

        if (e.kind() == ApiSurfaceExtractor.EntryKind.OPENAPI_SPEC) {
            sb.append("\n\n[Hardening Reminder] Dokumentasi OpenAPI/Swagger yang terbuka di produksi mempercepat pemetaan attack surface. ")
                    .append("Batasi akses hanya untuk jaringan internal/staging atau autentikasi admin.");
        } else if (e.kind() == ApiSurfaceExtractor.EntryKind.GRAPHQL_INTROSPECTION) {
            sb.append("\n\n[Hardening Reminder] GraphQL Introspection aktif di response! ")
                    .append("Disarankan menonaktifkan introspection di environment produksi dan menerapkan query depth/cost limiting.");
        }
        detailArea.setText(sb.toString());
        detailArea.setCaretPosition(0);
    }

    private void openExportDialog() {
        List<ApiSurfaceExtractor.SurfaceEntry> all = extractor.snapshot();
        if (all.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Belum ada data API Inventory untuk diekspor.", "Export Inventory", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        List<ApiSurfaceExtractor.SurfaceEntry> visible = getVisibleEntries();

        JComboBox<ApiSurfaceExtractor.ExportFormat> fmtCombo = new JComboBox<>(ApiSurfaceExtractor.ExportFormat.values());
        JComboBox<String> scopeCombo = new JComboBox<>(new String[]{
                "All Inventory Entries (" + all.size() + ")",
                "Currently Filtered Rows (" + visible.size() + ")"
        });

        JPanel panel = new JPanel(new GridLayout(0, 2, 8, 8));
        panel.add(new JLabel("Export Format:"));
        panel.add(fmtCombo);
        panel.add(new JLabel("Data Scope:"));
        panel.add(scopeCombo);

        if (JOptionPane.showConfirmDialog(this, panel, "Export API Surface Inventory",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) {
            return;
        }

        ApiSurfaceExtractor.ExportFormat format = (ApiSurfaceExtractor.ExportFormat) fmtCombo.getSelectedItem();
        if (format == null) {
            return;
        }
        List<ApiSurfaceExtractor.SurfaceEntry> target = scopeCombo.getSelectedIndex() == 1 ? visible : all;
        if (target.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Tidak ada item pada scope yang dipilih.", "Export Inventory", JOptionPane.WARNING_MESSAGE);
            return;
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Simpan " + format.displayName());
        chooser.setFileFilter(new FileNameExtensionFilter(format.displayName(), format.extension()));
        chooser.setSelectedFile(new File("burpai-inventory-" + FILE_TS_FMT.format(LocalDateTime.now()) + "." + format.extension()));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File chosen = chooser.getSelectedFile();
        String expectedExt = "." + format.extension();
        if (!chosen.getAbsolutePath().toLowerCase(Locale.ROOT).endsWith(expectedExt)) {
            chosen = new File(chosen.getAbsolutePath() + expectedExt);
        }
        Path path = chosen.toPath();
        List<ApiSurfaceExtractor.SurfaceEntry> immutable = List.copyOf(target);

        ioExecutor.submit(() -> {
            try {
                ApiSurfaceExtractor.exportToFile(format, immutable, projectName, path);
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this,
                        "API Inventory berhasil diekspor (" + immutable.size() + " entri):\n" + path,
                        "Export Berhasil",
                        JOptionPane.INFORMATION_MESSAGE
                ));
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this,
                        "Gagal mengekspor inventory:\n" + ex.getMessage(),
                        "Export Error",
                        JOptionPane.ERROR_MESSAGE
                ));
            }
        });
    }

    private List<ApiSurfaceExtractor.SurfaceEntry> getVisibleEntries() {
        List<ApiSurfaceExtractor.SurfaceEntry> list = new ArrayList<>(table.getRowCount());
        for (int r = 0; r < table.getRowCount(); r++) {
            int modelRow = table.convertRowIndexToModel(r);
            ApiSurfaceExtractor.SurfaceEntry item = tableModel.getAt(modelRow);
            if (item != null) {
                list.add(item);
            }
        }
        return list;
    }

    private void confirmAndClear() {
        int total = extractor.size();
        if (total == 0) {
            return;
        }
        int choice = JOptionPane.showConfirmDialog(
                this,
                "Bersihkan semua " + total + " entri Passive API Inventory?",
                "Clear Inventory",
                JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE
        );
        if (choice == JOptionPane.YES_OPTION) {
            extractor.clear();
        }
    }

    private static final class InventoryTableModel extends AbstractTableModel {
        private List<ApiSurfaceExtractor.SurfaceEntry> items = List.of();

        void setItems(List<ApiSurfaceExtractor.SurfaceEntry> newItems) {
            this.items = newItems == null ? List.of() : newItems;
            fireTableDataChanged();
        }

        ApiSurfaceExtractor.SurfaceEntry getAt(int row) {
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
            ApiSurfaceExtractor.SurfaceEntry e = items.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> e.host();
                case 1 -> e.kind().displayName();
                case 2 -> e.method();
                case 3 -> e.pathOrName();
                case 4 -> e.seenCount();
                case 5 -> e.source();
                case 6 -> e.detail();
                default -> "";
            };
        }
    }

    private static final class KindBadgeRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(
                JTable tbl, Object value, boolean isSelected, boolean hasFocus, int row, int column
        ) {
            Component c = super.getTableCellRendererComponent(tbl, value, isSelected, hasFocus, row, column);
            setFont(getFont().deriveFont(Font.BOLD));
            if (!isSelected) {
                String label = value == null ? "" : value.toString();
                if (label.contains("Introspection") || label.contains("Spec")) {
                    setForeground(new Color(202, 110, 0));
                } else if (label.contains("GraphQL") || label.contains("OpenAPI")) {
                    setForeground(new Color(124, 58, 237));
                } else if (label.contains("JS")) {
                    setForeground(new Color(37, 99, 235));
                } else {
                    setForeground(UIManager.getColor("Table.foreground"));
                }
            }
            return c;
        }
    }
}
