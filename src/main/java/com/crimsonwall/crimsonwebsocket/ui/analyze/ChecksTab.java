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
import com.crimsonwall.crimsonwebsocket.FrameStore;
import com.crimsonwall.crimsonwebsocket.analyze.AnalysisFeature;
import com.crimsonwall.crimsonwebsocket.analyze.CheckResult;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.ui.HintTable;
import com.crimsonwall.crimsonwebsocket.ui.Msg;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.SwingWorker;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableModel;

/**
 * Runs the checks of the loaded profile. It shows one row for each check. A second table shows
 * the findings of the selected check. A finding row links to its frame.
 */
@SuppressWarnings("serial")
public class ChecksTab extends JPanel {

    private static final long serialVersionUID = 1L;

    private final transient AnalysisFeature feature;
    private final transient FrameStore store;
    private final transient FramesTab framesTab;

    private final DefaultTableModel resultModel =
            new DefaultTableModel(
                    new String[] {
                        Msg.get("crimsonwebsocket.checks.col.check"),
                        Msg.get("crimsonwebsocket.checks.col.kind"),
                        Msg.get("crimsonwebsocket.checks.col.status"),
                        Msg.get("crimsonwebsocket.checks.col.findings"),
                        Msg.get("crimsonwebsocket.checks.col.detail")
                    },
                    0) {
                private static final long serialVersionUID = 1L;

                @Override
                public boolean isCellEditable(int row, int column) {
                    return false;
                }
            };
    private final DefaultTableModel findingModel =
            new DefaultTableModel(
                    new String[] {
                        Msg.get("crimsonwebsocket.checks.col.severity"),
                        Msg.get("crimsonwebsocket.checks.col.title"),
                        Msg.get("crimsonwebsocket.checks.col.channel"),
                        Msg.get("crimsonwebsocket.checks.col.frame"),
                        Msg.get("crimsonwebsocket.checks.col.evidence")
                    },
                    0) {
                private static final long serialVersionUID = 1L;

                @Override
                public boolean isCellEditable(int row, int column) {
                    return false;
                }
            };
    private final HintTable resultTable = new HintTable(resultModel);
    private final HintTable findingTable = new HintTable(findingModel);
    private final JTextArea frameText = new JTextArea();
    private final JLabel profileLabel = new JLabel();
    private final JButton runButton = new JButton(Msg.get("crimsonwebsocket.checks.run"));
    private final JLabel statusLabel = new JLabel(" ");
    private boolean running;
    private int generation;
    private final JCheckBox raise = new JCheckBox(Msg.get("crimsonwebsocket.checks.raise"), false);
    private final JCheckBox passive = new JCheckBox(Msg.get("crimsonwebsocket.checks.passive"));
    private transient List<CheckResult> results = new ArrayList<>();

    /**
     * Creates the tab.
     *
     * @param feature the analysis feature that runs the checks
     * @param store the frame store, for the linked frame text
     * @param framesTab the frames tab, which selects the linked frame
     */
    public ChecksTab(AnalysisFeature feature, FrameStore store, FramesTab framesTab) {
        super(new BorderLayout());
        this.feature = feature;
        this.store = store;
        this.framesTab = framesTab;

        resultTable.setEmptyText(Msg.get("crimsonwebsocket.checks.empty"));
        findingTable.setEmptyText(Msg.get("crimsonwebsocket.checks.findingsEmpty"));
        runButton.addActionListener(e -> run());
        runButton.setToolTipText(Msg.get("crimsonwebsocket.checks.run.tip"));
        JButton load = new JButton(Msg.get("crimsonwebsocket.checks.loadProfile"));
        load.addActionListener(e -> chooseProfile());
        load.setToolTipText(Msg.get("crimsonwebsocket.checks.loadProfile.tip"));
        JButton export = new JButton(Msg.get("crimsonwebsocket.checks.export"));
        export.addActionListener(e -> exportFindings());
        export.setToolTipText(Msg.get("crimsonwebsocket.checks.export.tip"));
        // The passive scan is on at start. The box shows the real state.
        passive.setSelected(feature.isPassiveScan());
        passive.setToolTipText(Msg.get("crimsonwebsocket.checks.passive.tip"));
        passive.addActionListener(e -> feature.setPassiveScan(passive.isSelected()));

        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        bar.add(runButton);
        bar.add(raise);
        bar.add(passive);
        bar.add(load);
        bar.add(export);
        bar.add(profileLabel);
        bar.add(statusLabel);
        add(bar, BorderLayout.NORTH);

        resultTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        resultTable.getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting()) {
                                showFindings();
                            }
                        });
        findingTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        findingTable
                .getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting()) {
                                linkFrame();
                            }
                        });
        frameText.setEditable(false);
        frameText.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

        JSplitPane lower =
                new JSplitPane(
                        JSplitPane.VERTICAL_SPLIT,
                        new JScrollPane(findingTable),
                        new JScrollPane(frameText));
        lower.setResizeWeight(0.5);
        JSplitPane main =
                new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(resultTable), lower);
        main.setResizeWeight(0.35);
        add(main, BorderLayout.CENTER);
        feature.addProfileListener(
                () -> javax.swing.SwingUtilities.invokeLater(this::updateProfileLabel));
        updateProfileLabel();
    }

    /** Clears results from the previous session. */
    public void reset() {
        Runnable action =
                () -> {
                    generation++;
                    results = new ArrayList<>();
                    resultModel.setRowCount(0);
                    findingModel.setRowCount(0);
                    frameText.setText("");
                    statusLabel.setText(" ");
                };
        if (javax.swing.SwingUtilities.isEventDispatchThread()) {
            action.run();
        } else {
            javax.swing.SwingUtilities.invokeLater(action);
        }
    }

    private void updateProfileLabel() {
        profileLabel.setText(Msg.get("crimsonwebsocket.checks.profile", feature.getProfile().getName()));
    }

    private void run() {
        if (running) {
            return;
        }
        running = true;
        runButton.setEnabled(false);
        statusLabel.setText(Msg.get("crimsonwebsocket.checks.running"));
        boolean raiseAlerts = raise.isSelected();
        int runGeneration = generation;
        // Run the checks off the event thread so large stores do not freeze ZAP.
        new SwingWorker<List<CheckResult>, Void>() {
            @Override
            protected List<CheckResult> doInBackground() {
                return feature.runChecks(raiseAlerts);
            }

            @Override
            protected void done() {
                running = false;
                runButton.setEnabled(true);
                try {
                    List<CheckResult> newResults = get();
                    if (runGeneration != generation) {
                        return;
                    }
                    results = newResults;
                    resultModel.setRowCount(0);
                    for (CheckResult result : results) {
                        resultModel.addRow(
                                new Object[] {
                                    result.getId(),
                                    result.getKind(),
                                    result.getStatus(),
                                    result.getCount(),
                                    result.getDetail()
                                });
                    }
                    findingModel.setRowCount(0);
                    updateProfileLabel();
                    statusLabel.setText(
                            Msg.get(
                                    "crimsonwebsocket.checks.done",
                                    String.valueOf(results.size())));
                } catch (Exception e) {
                    statusLabel.setText(Msg.get("crimsonwebsocket.checks.failed"));
                    JOptionPane.showMessageDialog(
                            ChecksTab.this,
                            e.getMessage(),
                            Msg.get("crimsonwebsocket.checks.runFailed"),
                            JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private void chooseProfile() {
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        try {
            feature.loadProfileUserFile(chooser.getSelectedFile().toPath());
            updateProfileLabel();
        } catch (IOException | IllegalArgumentException e) {
            JOptionPane.showMessageDialog(
                    this,
                    e.getMessage(),
                    Msg.get("crimsonwebsocket.checks.profileInvalid"),
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    /** Writes the current findings to a CSV or JSON file that the user picks. */
    private void exportFindings() {
        // Export every stored finding (passive, active, fuzz and checks), not only the last run.
        java.util.LinkedHashMap<String, Finding> unique = new java.util.LinkedHashMap<>();
        for (Finding finding : feature.findings()) {
            unique.putIfAbsent(findingKey(finding), finding);
        }
        for (CheckResult result : results) {
            for (Finding finding : result.getFindings()) {
                unique.putIfAbsent(findingKey(finding), finding);
            }
        }
        List<Finding> findings = new ArrayList<>(unique.values());
        String title = Msg.get("crimsonwebsocket.checks.export.title");
        if (findings.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    Msg.get("crimsonwebsocket.checks.export.none"),
                    title,
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        File lastDir = com.crimsonwall.crimsonwebsocket.ui.UiPreferences.getExportDirectory();
        if (lastDir != null && lastDir.isDirectory()) {
            chooser.setCurrentDirectory(lastDir);
        }
        chooser.setDialogTitle(title);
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
        // The file extension or the chosen filter selects the format.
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
                            Msg.get(
                                    "crimsonwebsocket.checks.export.replace",
                                    file.getName()),
                            title,
                            JOptionPane.YES_NO_OPTION,
                            JOptionPane.WARNING_MESSAGE);
            if (choice != JOptionPane.YES_OPTION) {
                return;
            }
        }
        try {
            String text = FindingExport.format(findings, format);
            Files.writeString(file.toPath(), text, StandardCharsets.UTF_8);
            statusLabel.setText(
                    Msg.get(
                            "crimsonwebsocket.checks.export.done",
                            String.valueOf(findings.size()),
                            file.getPath()));
        } catch (IOException e) {
            JOptionPane.showMessageDialog(
                    this,
                    Msg.get("crimsonwebsocket.checks.export.failed", e.getMessage()),
                    title,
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

    private void showFindings() {
        findingModel.setRowCount(0);
        int row = resultTable.getSelectedRow();
        if (row < 0 || row >= results.size()) {
            return;
        }
        for (Finding finding : results.get(row).getFindings()) {
            findingModel.addRow(
                    new Object[] {
                        finding.getSeverity(),
                        finding.getTitle(),
                        finding.getChannelId(),
                        finding.getFrameId(),
                        finding.getEvidence()
                    });
        }
    }

    /** Shows the frame of the selected finding and selects it in the frames tab. */
    private void linkFrame() {
        int row = findingTable.getSelectedRow();
        if (row < 0) {
            return;
        }
        long frameId = ((Number) findingModel.getValueAt(row, 3)).longValue();
        FrameRecord record = store.get(frameId);
        if (record == null) {
            frameText.setText(Msg.get("crimsonwebsocket.checks.frameMissing", String.valueOf(frameId)));
            return;
        }
        String payload = record.getPayload();
        frameText.setText(payload == null ? HexDump.of(orEmpty(record.getRawPayload())) : payload);
        frameText.setCaretPosition(0);
        framesTab.select(frameId);
    }

    private static String findingKey(Finding finding) {
        return finding.getCheckId()
                + "|"
                + finding.getChannelId()
                + "|"
                + finding.getFrameId()
                + "|"
                + finding.getEvidence();
    }

    private static byte[] orEmpty(byte[] data) {
        return data == null ? new byte[0] : data;
    }
}
