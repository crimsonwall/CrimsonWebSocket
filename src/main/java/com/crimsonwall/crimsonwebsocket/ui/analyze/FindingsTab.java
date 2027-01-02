/*
 * CrimsonWebSocket - protocol-agnostic WebSocket frame capture and mutation for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonwebsocket.ui.analyze;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import com.crimsonwall.crimsonwebsocket.FrameStore;
import com.crimsonwall.crimsonwebsocket.active.HandshakeCapture;
import com.crimsonwall.crimsonwebsocket.analyze.AnalysisFeature;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import com.crimsonwall.crimsonwebsocket.ui.HintTable;
import com.crimsonwall.crimsonwebsocket.ui.Msg;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.Timer;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableModel;

/**
 * One list for every finding: passive, active, fuzz and check results. Findings with the same
 * issue on the same channel are grouped with a count.
 */
@SuppressWarnings("serial")
public class FindingsTab extends JPanel {

    private static final long serialVersionUID = 1L;
    private static final int REFRESH_MS = 1500;

    private final transient AnalysisFeature feature;
    private final transient FrameStore store;
    private final transient FramesTab framesTab;
    private final transient ExtensionCrimsonWebSocket extension;
    private final DefaultTableModel model =
            new DefaultTableModel(
                    new Object[] {
                        Msg.get("crimsonwebsocket.findings.col.severity"),
                        Msg.get("crimsonwebsocket.findings.col.check"),
                        Msg.get("crimsonwebsocket.findings.col.title"),
                        Msg.get("crimsonwebsocket.findings.col.count"),
                        Msg.get("crimsonwebsocket.findings.col.channel"),
                        Msg.get("crimsonwebsocket.findings.col.frame"),
                        Msg.get("crimsonwebsocket.findings.col.evidence")
                    },
                    0) {
                private static final long serialVersionUID = 1L;

                @Override
                public boolean isCellEditable(int row, int column) {
                    return false;
                }

                @Override
                public Class<?> getColumnClass(int column) {
                    if (column == 3 || column == 4) {
                        return Integer.class;
                    }
                    if (column == 5) {
                        return Long.class;
                    }
                    return String.class;
                }
            };
    private final HintTable table = new HintTable(model);
    private final JTextArea detail = new JTextArea();
    private final JLabel summary = new JLabel(" ");
    private final JLabel notice = new JLabel(" ");
    private final JTextField filterField = new JTextField(16);
    private final JComboBox<String> severityBox =
            new JComboBox<>(
                    new String[] {"All", "HIGH", "MEDIUM", "LOW", "INFO"});
    private final Timer timer;
    private transient List<Finding> allGrouped = new ArrayList<>();
    private transient List<Finding> shown = new ArrayList<>();
    private transient String lastSnapshot = "";

    /**
     * Creates the findings tab.
     *
     * @param feature the analysis feature that holds findings
     * @param store the frame store for linked frames
     * @param framesTab the frames tab to select a linked frame
     */
    public FindingsTab(AnalysisFeature feature, FrameStore store, FramesTab framesTab) {
        this(feature, store, framesTab, null);
    }

    /**
     * Creates the findings tab with context actions.
     *
     * @param feature analysis feature
     * @param store frame store
     * @param framesTab frames tab
     * @param extension owner extension, or null
     */
    public FindingsTab(
            AnalysisFeature feature,
            FrameStore store,
            FramesTab framesTab,
            ExtensionCrimsonWebSocket extension) {
        super(new BorderLayout());
        this.feature = feature;
        this.store = store;
        this.framesTab = framesTab;
        this.extension = extension;
        table.setEmptyText(Msg.get("crimsonwebsocket.findings.empty"));
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoCreateRowSorter(true);
        detail.setEditable(false);
        detail.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        table.getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting()) {
                                showSelected();
                            }
                        });
        table.addMouseListener(
                new MouseAdapter() {
                    @Override
                    public void mousePressed(MouseEvent e) {
                        maybePopup(e);
                    }

                    @Override
                    public void mouseReleased(MouseEvent e) {
                        maybePopup(e);
                    }
                });
        JButton refresh = new JButton(Msg.get("crimsonwebsocket.findings.refresh"));
        refresh.addActionListener(e -> refresh());
        refresh.setToolTipText(Msg.get("crimsonwebsocket.findings.refresh.tip"));
        JButton clear = new JButton(Msg.get("crimsonwebsocket.findings.clear"));
        clear.addActionListener(e -> clearFindings());
        clear.setToolTipText(Msg.get("crimsonwebsocket.findings.clear.tip"));
        JButton export = new JButton(Msg.get("crimsonwebsocket.findings.export"));
        export.addActionListener(e -> exportFindings());
        export.setToolTipText(Msg.get("crimsonwebsocket.findings.export.tip"));
        filterField.setToolTipText(Msg.get("crimsonwebsocket.findings.filter.tip"));
        severityBox.setToolTipText(Msg.get("crimsonwebsocket.findings.severity.tip"));
        table.setToolTipText(Msg.get("crimsonwebsocket.findings.table.tip"));
        filterField
                .getDocument()
                .addDocumentListener(
                        new javax.swing.event.DocumentListener() {
                            @Override
                            public void insertUpdate(javax.swing.event.DocumentEvent e) {
                                applyFilter();
                            }

                            @Override
                            public void removeUpdate(javax.swing.event.DocumentEvent e) {
                                applyFilter();
                            }

                            @Override
                            public void changedUpdate(javax.swing.event.DocumentEvent e) {
                                applyFilter();
                            }
                        });
        severityBox.addActionListener(e -> applyFilter());
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        bar.add(refresh);
        bar.add(clear);
        bar.add(export);
        bar.add(new JLabel(Msg.get("crimsonwebsocket.findings.filter")));
        bar.add(filterField);
        bar.add(severityBox);
        bar.add(summary);
        bar.add(notice);
        JSplitPane split =
                new JSplitPane(
                        JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), new JScrollPane(detail));
        split.setResizeWeight(0.65);
        add(bar, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
        timer = new Timer(REFRESH_MS, e -> refresh());
        timer.start();
        refresh();
    }

    /** Reloads findings from the feature, grouping equal issues without losing selection. */
    public void refresh() {
        List<Finding> current = feature.findings();
        LinkedHashMap<String, Finding> grouped = new LinkedHashMap<>();
        for (Finding finding : current) {
            String key =
                    finding.getCheckId()
                            + "|"
                            + finding.getChannelId()
                            + "|"
                            + finding.getTitle();
            Finding existing = grouped.get(key);
            if (existing == null) {
                grouped.put(key, finding);
            } else {
                grouped.put(key, existing.withCount(existing.getCount() + finding.getCount()));
            }
        }
        String snapshot = snapshot(new ArrayList<>(grouped.values()));
        if (snapshot.equals(lastSnapshot)) {
            return;
        }
        lastSnapshot = snapshot;
        allGrouped = new ArrayList<>(grouped.values());
        applyFilter();
    }

    private static String snapshot(List<Finding> findings) {
        StringBuilder out = new StringBuilder();
        for (Finding finding : findings) {
            out.append(finding.dedupeKey())
                    .append('|')
                    .append(finding.getCount())
                    .append(';');
        }
        return out.toString();
    }

    private void applyFilter() {
        String selectedKey = selectedKey();
        String filter = filterField.getText().trim().toLowerCase(Locale.ROOT);
        String severity = String.valueOf(severityBox.getSelectedItem());
        shown = new ArrayList<>();
        for (Finding finding : allGrouped) {
            if (!"All".equals(severity)
                    && !finding.getSeverity().name().equalsIgnoreCase(severity)) {
                continue;
            }
            if (!filter.isEmpty()) {
                String haystack =
                        (finding.getCheckId()
                                        + " "
                                        + finding.getTitle()
                                        + " "
                                        + finding.getEvidence()
                                        + " "
                                        + finding.getChannelId())
                                .toLowerCase(Locale.ROOT);
                if (!haystack.contains(filter)) {
                    continue;
                }
            }
            shown.add(finding);
        }
        model.setRowCount(0);
        int high = 0;
        int medium = 0;
        for (Finding finding : shown) {
            if (finding.getSeverity() == Severity.HIGH) {
                high++;
            } else if (finding.getSeverity() == Severity.MEDIUM) {
                medium++;
            }
            model.addRow(
                    new Object[] {
                        finding.getSeverity().name(),
                        finding.getCheckId(),
                        finding.getTitle(),
                        finding.getCount(),
                        finding.getChannelId(),
                        finding.getFrameId(),
                        finding.getEvidence()
                    });
        }
        summary.setText(
                Msg.get(
                        "crimsonwebsocket.findings.summary",
                        String.valueOf(shown.size()),
                        String.valueOf(high),
                        String.valueOf(medium)));
        table.setEmptyText(
                allGrouped.isEmpty()
                        ? Msg.get("crimsonwebsocket.findings.empty")
                        : Msg.get("crimsonwebsocket.findings.emptyFilter"));
        if (selectedKey != null) {
            selectKey(selectedKey);
        }
    }

    private String selectedKey() {
        int view = table.getSelectedRow();
        if (view < 0 || view >= shown.size()) {
            return null;
        }
        int modelRow = table.convertRowIndexToModel(view);
        if (modelRow < 0 || modelRow >= shown.size()) {
            return null;
        }
        Finding finding = shown.get(modelRow);
        return finding.getCheckId()
                + "|"
                + finding.getChannelId()
                + "|"
                + finding.getTitle();
    }

    private void selectKey(String key) {
        for (int row = 0; row < shown.size(); row++) {
            Finding finding = shown.get(row);
            String rowKey =
                    finding.getCheckId()
                            + "|"
                            + finding.getChannelId()
                            + "|"
                            + finding.getTitle();
            if (rowKey.equals(key)) {
                int view = table.convertRowIndexToView(row);
                if (view >= 0) {
                    table.getSelectionModel().setSelectionInterval(view, view);
                }
                return;
            }
        }
    }

    /** Clears the table. The next refresh loads current findings. */
    public void reset() {
        Runnable action =
                () -> {
                    allGrouped = new ArrayList<>();
                    shown = new ArrayList<>();
                    lastSnapshot = "";
                    model.setRowCount(0);
                    detail.setText("");
                    summary.setText(" ");
                };
        if (javax.swing.SwingUtilities.isEventDispatchThread()) {
            action.run();
        } else {
            javax.swing.SwingUtilities.invokeLater(action);
        }
    }

    /** Stops the refresh timer. */
    public void stop() {
        timer.stop();
    }

    private void clearFindings() {
        int choice =
                JOptionPane.showConfirmDialog(
                        this,
                        Msg.get("crimsonwebsocket.findings.clearConfirm"),
                        Msg.get("crimsonwebsocket.findings.clear"),
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.WARNING_MESSAGE);
        if (choice != JOptionPane.YES_OPTION) {
            return;
        }
        feature.clearFindings();
        lastSnapshot = "";
        refresh();
    }

    private void exportFindings() {
        List<Finding> findings = new ArrayList<>(shown);
        if (findings.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    Msg.get("crimsonwebsocket.checks.export.none"),
                    Msg.get("crimsonwebsocket.findings.export"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        File lastDir = com.crimsonwall.crimsonwebsocket.ui.UiPreferences.getExportDirectory();
        if (lastDir != null && lastDir.isDirectory()) {
            chooser.setCurrentDirectory(lastDir);
        }
        chooser.setDialogTitle(Msg.get("crimsonwebsocket.findings.export"));
        FileNameExtensionFilter csv =
                new FileNameExtensionFilter(Msg.get("crimsonwebsocket.checks.export.csv"), "csv");
        FileNameExtensionFilter json =
                new FileNameExtensionFilter(Msg.get("crimsonwebsocket.checks.export.json"), "json");
        FileNameExtensionFilter sarif =
                new FileNameExtensionFilter(Msg.get("crimsonwebsocket.checks.export.sarif"), "sarif");
        FileNameExtensionFilter junit =
                new FileNameExtensionFilter(Msg.get("crimsonwebsocket.checks.export.junit"), "xml");
        chooser.addChoosableFileFilter(csv);
        chooser.addChoosableFileFilter(json);
        chooser.addChoosableFileFilter(sarif);
        chooser.addChoosableFileFilter(junit);
        chooser.setFileFilter(csv);
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        com.crimsonwall.crimsonwebsocket.ui.UiPreferences.setExportDirectory(file.getParentFile());
        String format = exportFormat(file, chooser.getFileFilter(), csv, json, sarif, junit);
        if (!file.getName().contains(".")) {
            String extension =
                    "sarif".equals(format)
                            ? ".sarif"
                            : "junit".equals(format)
                                    ? ".xml"
                                    : "json".equals(format) ? ".json" : ".csv";
            file = new File(file.getPath() + extension);
        }
        if (file.exists()) {
            int choice =
                    JOptionPane.showConfirmDialog(
                            this,
                            Msg.get("crimsonwebsocket.checks.export.replace", file.getName()),
                            Msg.get("crimsonwebsocket.findings.export"),
                            JOptionPane.YES_NO_OPTION,
                            JOptionPane.WARNING_MESSAGE);
            if (choice != JOptionPane.YES_OPTION) {
                return;
            }
        }
        try {
            String text = FindingExport.format(findings, format);
            Files.writeString(file.toPath(), text, StandardCharsets.UTF_8);
            notice.setText(
                    Msg.get(
                            "crimsonwebsocket.checks.export.done",
                            String.valueOf(findings.size()),
                            file.getPath()));
        } catch (IOException e) {
            notice.setText(Msg.get("crimsonwebsocket.checks.export.failed", e.getMessage()));
            JOptionPane.showMessageDialog(
                    this,
                    Msg.get("crimsonwebsocket.checks.export.failed", e.getMessage()),
                    Msg.get("crimsonwebsocket.findings.export"),
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    private static String exportFormat(
            File file,
            javax.swing.filechooser.FileFilter filter,
            FileNameExtensionFilter csv,
            FileNameExtensionFilter json,
            FileNameExtensionFilter sarif,
            FileNameExtensionFilter junit) {
        String lower = file.getName().toLowerCase(Locale.ROOT);
        if (lower.endsWith(".sarif") || lower.endsWith(".sarif.json") || filter == sarif) {
            return "sarif";
        }
        if (lower.endsWith(".xml") || filter == junit) {
            return "junit";
        }
        if (lower.endsWith(".json") || (filter == json && !lower.endsWith(".csv"))) {
            return "json";
        }
        return "csv";
    }

    private Finding selectedFinding() {
        int view = table.getSelectedRow();
        if (view < 0) {
            return null;
        }
        int modelRow = table.convertRowIndexToModel(view);
        if (modelRow < 0 || modelRow >= shown.size()) {
            return null;
        }
        return shown.get(modelRow);
    }

    private void maybePopup(MouseEvent e) {
        if (!e.isPopupTrigger()) {
            return;
        }
        int view = table.rowAtPoint(e.getPoint());
        if (view < 0) {
            return;
        }
        table.getSelectionModel().setSelectionInterval(view, view);
        Finding finding = selectedFinding();
        if (finding == null) {
            return;
        }
        JPopupMenu menu = new JPopupMenu();
        JMenuItem open = new JMenuItem(Msg.get("crimsonwebsocket.findings.menu.open"));
        open.setEnabled(finding.getFrameId() >= 0 && store.get(finding.getFrameId()) != null);
        open.addActionListener(ev -> framesTab.select(finding.getFrameId()));
        menu.add(open);
        JMenuItem copy = new JMenuItem(Msg.get("crimsonwebsocket.findings.menu.copy"));
        copy.addActionListener(
                ev ->
                        Toolkit.getDefaultToolkit()
                                .getSystemClipboard()
                                .setContents(
                                        new StringSelection(
                                                String.valueOf(finding.getEvidence())),
                                        null));
        menu.add(copy);
        if (extension != null) {
            JMenuItem replay =
                    new JMenuItem(Msg.get("crimsonwebsocket.findings.menu.replay"));
            replay.setEnabled(
                    finding.getFrameId() >= 0 && store.get(finding.getFrameId()) != null);
            replay.addActionListener(
                    ev -> {
                        try {
                            extension.replay(finding.getFrameId(), "");
                        } catch (IOException | IllegalStateException ex) {
                            // The ZAP mode or scope can refuse the replay. Show the reason.
                            detail.setText(
                                    Msg.get(
                                            "crimsonwebsocket.composer.replayFailed",
                                            ex.getMessage()));
                        }
                    });
            menu.add(replay);
            JMenuItem fuzz = new JMenuItem(Msg.get("crimsonwebsocket.findings.menu.fuzz"));
            fuzz.setEnabled(finding.getFrameId() >= 0);
            fuzz.addActionListener(
                    ev -> {
                        FrameRecord frame = store.get(finding.getFrameId());
                        if (frame == null || frame.getPayload() == null) {
                            return;
                        }
                        String url = null;
                        if (extension.findChannel(frame.getChannelId()) != null) {
                            url =
                                    HandshakeCapture.toWsUri(
                                                    extension.findChannel(frame.getChannelId())
                                                            .getUrl())
                                            .toString();
                        }
                        extension.sendToFuzzer(frame.getChannelId(), url, frame.getPayload());
                    });
            menu.add(fuzz);
            JMenuItem active = new JMenuItem(Msg.get("crimsonwebsocket.findings.menu.active"));
            active.setEnabled(finding.getChannelId() >= 0);
            active.addActionListener(ev -> extension.sendToActiveTests(finding.getChannelId()));
            menu.add(active);
        }
        menu.show(e.getComponent(), e.getX(), e.getY());
    }

    private void showSelected() {
        int view = table.getSelectedRow();
        if (view < 0 || view >= shown.size()) {
            detail.setText("");
            return;
        }
        Finding finding = shown.get(table.convertRowIndexToModel(view));
        StringBuilder text = new StringBuilder();
        text.append(finding.getSeverity())
                .append(": ")
                .append(finding.getTitle())
                .append('\n')
                .append("Check: ")
                .append(finding.getCheckId())
                .append(" (count ")
                .append(finding.getCount())
                .append(")\nCWE-")
                .append(finding.getCwe())
                .append(" / WASC-")
                .append(finding.getWascId())
                .append('\n');
        if (finding.getUri() != null) {
            text.append("URI: ").append(finding.getUri()).append('\n');
        }
        text.append('\n')
                .append(finding.getDescription())
                .append("\n\nEvidence: ")
                .append(finding.getEvidence());
        if (finding.getAttack() != null) {
            text.append("\nAttack: ").append(finding.getAttack());
        }
        if (finding.getSolution() != null) {
            text.append("\n\nSolution: ").append(finding.getSolution());
        }
        if (finding.getReference() != null) {
            text.append("\n\nReference: ").append(finding.getReference());
        }
        detail.setText(text.toString());
        detail.setCaretPosition(0);
        long frameId = finding.getFrameId();
        if (frameId >= 0) {
            FrameRecord record = store.get(frameId);
            if (record != null && framesTab != null) {
                framesTab.select(frameId);
            }
        }
    }
}
