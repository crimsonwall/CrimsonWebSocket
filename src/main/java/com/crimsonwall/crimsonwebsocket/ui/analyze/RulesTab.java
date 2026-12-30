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

import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.RuleEngine;
import com.crimsonwall.crimsonwebsocket.ui.HintTable;
import com.crimsonwall.crimsonwebsocket.ui.Msg;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.awt.Font;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.swing.BoxLayout;
import javax.swing.DefaultCellEditor;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.ListSelectionModel;
import javax.swing.table.DefaultTableModel;

/** Visual editor for mutation rules: a summary list and an action-aware form. */
@SuppressWarnings("serial")
public class RulesTab extends JPanel {

    private static final long serialVersionUID = 1L;

    private static final int ID = 0;
    private static final int DIRECTION = 1;
    private static final int OPCODE = 2;
    private static final int CHANNEL = 3;
    private static final int JSON_FIELD = 4;
    private static final int JSON_VALUE = 5;
    private static final int REGEX = 6;
    private static final int COUNT = 7;
    private static final int ACTION = 8;
    private static final int PATH = 9;
    private static final int VALUE = 10;
    private static final int PATTERN = 11;
    private static final int REPLACEMENT = 12;
    private static final int RAW_JSON = 13;

    private final transient ExtensionCrimsonWebSocket extension;
    private final List<String[]> rows = new ArrayList<>();
    private final DefaultTableModel summaryModel =
            new DefaultTableModel(
                    new Object[] {
                        Msg.get("crimsonwebsocket.rules.col.id"),
                        Msg.get("crimsonwebsocket.rules.col.match"),
                        Msg.get("crimsonwebsocket.rules.col.action"),
                        Msg.get("crimsonwebsocket.rules.col.status")
                    },
                    0) {
                private static final long serialVersionUID = 1L;

                @Override
                public boolean isCellEditable(int row, int column) {
                    return false;
                }
            };
    private final HintTable table = new HintTable(summaryModel);
    private final JLabel status = new JLabel(" ");
    private final JLabel hits = new JLabel(" ");
    private final JTextField idField = new JTextField(18);
    private final JComboBox<String> directionBox =
            new JComboBox<>(new String[] {"", "c2s", "s2c"});
    private final JTextField opcodeField = new JTextField(8);
    private final JTextField channelField = new JTextField(8);
    private final JTextField jsonFieldField = new JTextField(16);
    private final JTextField jsonValueField = new JTextField(16);
    private final JTextField regexField = new JTextField(20);
    private final JTextField countField = new JTextField(8);
    private final JComboBox<String> actionBox = new JComboBox<>(RuleJson.ACTIONS);
    private final JTextField pathField = new JTextField(18);
    private final JTextField valueField = new JTextField(18);
    private final JCheckBox rawJsonBox = new JCheckBox(Msg.get("crimsonwebsocket.rules.rawJson"));
    private final JTextField patternField = new JTextField(18);
    private final JTextField replacementField = new JTextField(18);
    private final JPanel actionFields = new JPanel();
    private final Map<String, JPanel> actionRows = new LinkedHashMap<>();
    private final JTextArea previewArea = new JTextArea(5, 40);
    private boolean loadingSelection;
    private boolean dirty;
    private int lastLoadedRow = -1;

    /**
     * Creates the tab.
     *
     * @param extension the extension that holds the rules
     */
    public RulesTab(ExtensionCrimsonWebSocket extension) {
        super(new BorderLayout());
        this.extension = extension;
        table.setEmptyText(Msg.get("crimsonwebsocket.rules.empty"));
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting() && !loadingSelection) {
                                if (dirty) {
                                    int choice =
                                            JOptionPane.showConfirmDialog(
                                                    this,
                                                    Msg.get("crimsonwebsocket.rules.discard"),
                                                    Msg.get("crimsonwebsocket.rules.invalid"),
                                                    JOptionPane.YES_NO_OPTION,
                                                    JOptionPane.WARNING_MESSAGE);
                                    if (choice != JOptionPane.YES_OPTION) {
                                        loadingSelection = true;
                                        if (lastLoadedRow >= 0
                                                && lastLoadedRow < table.getRowCount()) {
                                            table.setRowSelectionInterval(
                                                    lastLoadedRow, lastLoadedRow);
                                        }
                                        loadingSelection = false;
                                        return;
                                    }
                                    dirty = false;
                                }
                                loadSelected();
                            }
                        });

        JButton add = new JButton(Msg.get("crimsonwebsocket.rules.add"));
        add.addActionListener(e -> addRule());
        JButton remove = new JButton(Msg.get("crimsonwebsocket.rules.remove"));
        remove.addActionListener(e -> removeSelected());
        JButton update = new JButton(Msg.get("crimsonwebsocket.rules.update"));
        update.addActionListener(e -> updateSelected());
        JButton apply = new JButton(Msg.get("crimsonwebsocket.rules.apply"));
        apply.addActionListener(e -> apply());
        JButton reload = new JButton(Msg.get("crimsonwebsocket.rules.reload"));
        reload.addActionListener(e -> reload());
        JButton refreshStatus = new JButton(Msg.get("crimsonwebsocket.rules.statusRefresh"));
        refreshStatus.addActionListener(e -> updateHitStatus());
        JButton templates = new JButton(Msg.get("crimsonwebsocket.rules.templates"));
        templates.addActionListener(e -> showTemplates(templates));

        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        bar.add(add);
        bar.add(remove);
        bar.add(update);
        bar.add(apply);
        bar.add(reload);
        bar.add(templates);
        bar.add(refreshStatus);
        bar.add(status);
        bar.add(hits);

        JSplitPane split =
                new JSplitPane(
                        JSplitPane.VERTICAL_SPLIT,
                        new JScrollPane(table),
                        buildEditor());
        split.setResizeWeight(0.35);
        add(bar, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
        actionBox.addActionListener(e -> updateActionFields());
        reload();
    }

    private JPanel buildEditor() {
        JPanel editor = new JPanel(new BorderLayout(6, 6));
        JPanel match = new JPanel(new GridLayout(0, 4, 4, 4));
        match.add(new JLabel(Msg.get("crimsonwebsocket.rules.col.id")));
        match.add(idField);
        match.add(new JLabel(Msg.get("crimsonwebsocket.rules.direction")));
        match.add(directionBox);
        match.add(new JLabel(Msg.get("crimsonwebsocket.rules.opcode")));
        match.add(opcodeField);
        match.add(new JLabel(Msg.get("crimsonwebsocket.rules.channel")));
        match.add(channelField);
        match.add(new JLabel(Msg.get("crimsonwebsocket.rules.jsonField")));
        match.add(jsonFieldField);
        match.add(new JLabel(Msg.get("crimsonwebsocket.rules.jsonValue")));
        match.add(jsonValueField);
        match.add(new JLabel(Msg.get("crimsonwebsocket.rules.regex")));
        match.add(regexField);
        match.add(new JLabel(Msg.get("crimsonwebsocket.rules.count")));
        match.add(countField);

        actionFields.setLayout(new BoxLayout(actionFields, BoxLayout.Y_AXIS));
        actionFields.add(row(Msg.get("crimsonwebsocket.rules.col.action"), actionBox, "action"));
        actionRows.put("path", row(Msg.get("crimsonwebsocket.rules.path"), pathField, "path"));
        actionRows.put("value", row(Msg.get("crimsonwebsocket.rules.value"), valueField, "value"));
        actionRows.put("rawJson", row("", rawJsonBox, "rawJson"));
        actionRows.put(
                "pattern", row(Msg.get("crimsonwebsocket.rules.pattern"), patternField, "pattern"));
        actionRows.put(
                "replacement",
                row(
                        Msg.get("crimsonwebsocket.rules.replacement"),
                        replacementField,
                        "replacement"));
        for (JPanel row : actionRows.values()) {
            actionFields.add(row);
        }
        JPanel actionWrapper =
                new JPanel(new BorderLayout());
        actionWrapper.add(actionFields, BorderLayout.NORTH);
        editor.add(match, BorderLayout.NORTH);
        editor.add(actionWrapper, BorderLayout.CENTER);

        previewArea.setEditable(false);
        previewArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JPanel previewPanel = new JPanel(new BorderLayout(4, 4));
        JButton previewButton = new JButton(Msg.get("crimsonwebsocket.rules.preview"));
        previewButton.setToolTipText(Msg.get("crimsonwebsocket.rules.preview.tip"));
        previewButton.addActionListener(e -> previewRule());
        previewPanel.add(previewButton, BorderLayout.NORTH);
        previewPanel.add(new JScrollPane(previewArea), BorderLayout.CENTER);
        editor.add(previewPanel, BorderLayout.SOUTH);
        attachDirtyListeners();
        updateActionFields();
        return editor;
    }

    private void attachDirtyListeners() {
        DocumentListener listener =
                new DocumentListener() {
                    @Override
                    public void insertUpdate(DocumentEvent e) {
                        markDirty();
                    }

                    @Override
                    public void removeUpdate(DocumentEvent e) {
                        markDirty();
                    }

                    @Override
                    public void changedUpdate(DocumentEvent e) {
                        markDirty();
                    }
                };
        for (JTextField field :
                List.of(
                        idField,
                        opcodeField,
                        channelField,
                        jsonFieldField,
                        jsonValueField,
                        regexField,
                        countField,
                        pathField,
                        valueField,
                        patternField,
                        replacementField)) {
            field.getDocument().addDocumentListener(listener);
        }
        directionBox.addActionListener(e -> markDirty());
        actionBox.addActionListener(e -> markDirty());
        rawJsonBox.addActionListener(e -> markDirty());
    }

    private void markDirty() {
        if (loadingSelection) {
            return;
        }
        if (!dirty) {
            dirty = true;
            status.setText(Msg.get("crimsonwebsocket.rules.unsaved"));
        }
    }

    private void showTemplates(JButton anchor) {
        JPopupMenu menu = new JPopupMenu();
        addTemplate(
                menu,
                Msg.get("crimsonwebsocket.rules.template.dropPing"),
                row("drop-ping", "", "", "", "", "", "", "", "drop", "", "", "", "", ""));
        addTemplate(
                menu,
                Msg.get("crimsonwebsocket.rules.template.changeId"),
                row("change-id", "", "", "", "", "", "", "", "setJson", "id", "CW-NEW", "", "", ""));
        addTemplate(
                menu,
                Msg.get("crimsonwebsocket.rules.template.addField"),
                row("add-field", "", "", "", "", "", "", "", "setJson", "cwTest", "CW-1", "", "", ""));
        addTemplate(
                menu,
                Msg.get("crimsonwebsocket.rules.template.replaceToken"),
                row(
                        "replace-token",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "regexReplace",
                        "",
                        "",
                        "token=([^&\" ]+)",
                        "token=CW-NEW",
                        ""));
        menu.show(anchor, 0, anchor.getHeight());
    }

    private void addTemplate(JPopupMenu menu, String label, String[] rule) {
        JMenuItem item = new JMenuItem(label);
        item.addActionListener(
                e -> {
                    rows.add(rule);
                    refreshSummary();
                    loadingSelection = true;
                    table.setRowSelectionInterval(
                            summaryModel.getRowCount() - 1, summaryModel.getRowCount() - 1);
                    loadingSelection = false;
                    loadSelected();
                    dirty = true;
                    status.setText(Msg.get("crimsonwebsocket.rules.unsaved"));
                });
        menu.add(item);
    }

    private static String[] row(
            String id,
            String direction,
            String opcode,
            String channel,
            String jsonField,
            String jsonValue,
            String regex,
            String count,
            String action,
            String path,
            String value,
            String pattern,
            String replacement,
            String rawJson) {
        return new String[] {
            id,
            direction,
            opcode,
            channel,
            jsonField,
            jsonValue,
            regex,
            count,
            action,
            path,
            value,
            pattern,
            replacement,
            rawJson
        };
    }

    private void previewRule() {
        int view = table.getSelectedRow();
        if (view < 0) {
            previewArea.setText(Msg.get("crimsonwebsocket.rules.preview.noRule"));
            return;
        }
        FrameRecord frame = null;
        var frames = extension.getStore().list(null, 0L, extension.getStore().getMaxFrames());
        for (int i = frames.size() - 1; i >= 0; i--) {
            FrameRecord candidate = frames.get(i);
            if (candidate.getPayload() != null) {
                frame = candidate;
                break;
            }
        }
        if (frame == null) {
            previewArea.setText(Msg.get("crimsonwebsocket.rules.preview.noFrame"));
            return;
        }
        try {
            RuleEngine previewEngine = new RuleEngine();
            previewEngine.setFromJson(RuleJson.toJson(java.util.Collections.singletonList(readEditor())));
            String before = frame.getPayload();
            RuleEngine.Applied applied =
                    previewEngine.apply(
                            before, frame.getChannelId(), frame.getDirection(), frame.getOpcode());
            StringBuilder out = new StringBuilder();
            out.append(Msg.get("crimsonwebsocket.rules.preview.before"))
                    .append('\n')
                    .append(before)
                    .append("\n\n")
                    .append(Msg.get("crimsonwebsocket.rules.preview.after"))
                    .append('\n')
                    .append(applied.getPayload());
            if (!applied.getErrors().isEmpty()) {
                out.append("\n\nErrors: ").append(applied.getErrorText());
            }
            previewArea.setText(out.toString());
            previewArea.setCaretPosition(0);
        } catch (RuntimeException e) {
            previewArea.setText(
                    Msg.get("crimsonwebsocket.rules.preview.error", e.getMessage()));
        }
    }

    private JPanel row(String label, Component component, String name) {
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 1));
        JLabel text = new JLabel(label);
        text.setPreferredSize(new java.awt.Dimension(120, 20));
        row.add(text);
        row.add(component);
        row.setName(name);
        return row;
    }

    private void updateActionFields() {
        String action = String.valueOf(actionBox.getSelectedItem());
        boolean setJson = "setJson".equals(action);
        boolean removeJson = "removeJson".equals(action);
        boolean regex = "regexReplace".equals(action);
        boolean text = "prefix".equals(action) || "append".equals(action);
        show("path", setJson || removeJson);
        show("value", setJson || text);
        show("rawJson", setJson);
        show("pattern", regex);
        show("replacement", regex);
        actionFields.revalidate();
        actionFields.repaint();
    }

    private void show(String name, boolean visible) {
        JPanel row = actionRows.get(name);
        if (row != null) {
            row.setVisible(visible);
        }
    }

    private void addRule() {
        String[] blank = new String[RuleJson.COLUMNS.length];
        java.util.Arrays.fill(blank, "");
        blank[ID] = "rule-" + (rows.size() + 1);
        blank[ACTION] = "append";
        rows.add(blank);
        refreshSummary();
        loadingSelection = true;
        table.setRowSelectionInterval(summaryModel.getRowCount() - 1,
                summaryModel.getRowCount() - 1);
        loadingSelection = false;
        loadSelected();
        dirty = true;
        status.setText(Msg.get("crimsonwebsocket.rules.unsaved"));
    }

    private void removeSelected() {
        int view = table.getSelectedRow();
        if (view < 0) {
            return;
        }
        int row = table.convertRowIndexToModel(view);
        if (row >= 0 && row < rows.size()) {
            rows.remove(row);
            dirty = true;
            refreshSummary();
            if (!rows.isEmpty()) {
                int next = Math.min(row, rows.size() - 1);
                table.setRowSelectionInterval(next, next);
                loadSelected();
                dirty = true;
                status.setText(Msg.get("crimsonwebsocket.rules.unsaved"));
            } else {
                clearEditor();
            }
        }
    }

    private void updateSelected() {
        int view = table.getSelectedRow();
        if (view < 0) {
            addRule();
            view = table.getSelectedRow();
        }
        int row = table.convertRowIndexToModel(view);
        if (row < 0 || row >= rows.size()) {
            return;
        }
        rows.set(row, readEditor());
        refreshSummary();
        table.setRowSelectionInterval(row, row);
        dirty = true;
        status.setText(Msg.get("crimsonwebsocket.rules.updated"));
    }

    private String[] readEditor() {
        String[] row = new String[RuleJson.COLUMNS.length];
        java.util.Arrays.fill(row, "");
        row[ID] = idField.getText().trim();
        row[DIRECTION] = String.valueOf(directionBox.getSelectedItem());
        row[OPCODE] = opcodeField.getText().trim();
        row[CHANNEL] = channelField.getText().trim();
        row[JSON_FIELD] = jsonFieldField.getText().trim();
        row[JSON_VALUE] = jsonValueField.getText();
        row[REGEX] = regexField.getText();
        row[COUNT] = countField.getText().trim();
        row[ACTION] = String.valueOf(actionBox.getSelectedItem());
        row[PATH] = pathField.getText().trim();
        row[VALUE] = valueField.getText();
        row[PATTERN] = patternField.getText();
        row[REPLACEMENT] = replacementField.getText();
        row[RAW_JSON] = rawJsonBox.isSelected() ? "true" : "";
        return row;
    }

    private void loadSelected() {
        int view = table.getSelectedRow();
        if (view < 0) {
            return;
        }
        int row = table.convertRowIndexToModel(view);
        if (row < 0 || row >= rows.size()) {
            return;
        }
        loadingSelection = true;
        try {
            lastLoadedRow = row;
            String[] rule = rows.get(row);
            idField.setText(at(rule, ID));
            directionBox.setSelectedItem(at(rule, DIRECTION));
            opcodeField.setText(at(rule, OPCODE));
            channelField.setText(at(rule, CHANNEL));
            jsonFieldField.setText(at(rule, JSON_FIELD));
            jsonValueField.setText(at(rule, JSON_VALUE));
            regexField.setText(at(rule, REGEX));
            countField.setText(at(rule, COUNT));
            actionBox.setSelectedItem(at(rule, ACTION).isEmpty() ? "append" : at(rule, ACTION));
            pathField.setText(at(rule, PATH));
            valueField.setText(at(rule, VALUE));
            patternField.setText(at(rule, PATTERN));
            replacementField.setText(at(rule, REPLACEMENT));
            rawJsonBox.setSelected("true".equalsIgnoreCase(at(rule, RAW_JSON)));
            updateActionFields();
            dirty = false;
            showSelectedRuleStatus(at(rule, ID));
        } finally {
            loadingSelection = false;
        }
    }

    private void clearEditor() {
        loadingSelection = true;
        try {
            idField.setText("");
            opcodeField.setText("");
            channelField.setText("");
            jsonFieldField.setText("");
            jsonValueField.setText("");
            regexField.setText("");
            countField.setText("");
            actionBox.setSelectedItem("append");
            pathField.setText("");
            valueField.setText("");
            patternField.setText("");
            replacementField.setText("");
            rawJsonBox.setSelected(false);
            updateActionFields();
            dirty = false;
        } finally {
            loadingSelection = false;
        }
    }

    private static String at(String[] row, int index) {
        return row == null || index >= row.length || row[index] == null ? "" : row[index];
    }

    private void refreshSummary() {
        int selected = table.getSelectedRow();
        summaryModel.setRowCount(0);
        for (String[] row : rows) {
            summaryModel.addRow(
                    new Object[] {
                        at(row, ID),
                        matchSummary(row),
                        actionSummary(row),
                        ruleStatus(at(row, ID))
                    });
        }
        if (selected >= 0 && selected < summaryModel.getRowCount()) {
            loadingSelection = true;
            table.setRowSelectionInterval(selected, selected);
            loadingSelection = false;
        }
    }

    private static String matchSummary(String[] row) {
        StringBuilder out = new StringBuilder();
        if (!at(row, DIRECTION).isEmpty()) {
            out.append(at(row, DIRECTION)).append(" ");
        }
        if (!at(row, OPCODE).isEmpty()) {
            out.append("opcode=").append(at(row, OPCODE)).append(" ");
        }
        if (!at(row, CHANNEL).isEmpty()) {
            out.append("channel=").append(at(row, CHANNEL)).append(" ");
        }
        if (!at(row, JSON_FIELD).isEmpty()) {
            out.append(at(row, JSON_FIELD)).append("=").append(at(row, JSON_VALUE)).append(" ");
        }
        if (!at(row, REGEX).isEmpty()) {
            out.append("regex=").append(at(row, REGEX));
        }
        return out.toString().trim();
    }

    private static String actionSummary(String[] row) {
        String action = at(row, ACTION);
        if ("setJson".equals(action) || "removeJson".equals(action)) {
            return action + " " + at(row, PATH);
        }
        if ("regexReplace".equals(action)) {
            return action + " " + at(row, PATTERN);
        }
        if ("prefix".equals(action) || "append".equals(action)) {
            return action + " " + at(row, VALUE);
        }
        return action;
    }

    private String ruleStatus(String id) {
        for (RuleEngine.RuleStatus item : extension.getRules().status()) {
            if (item.getId().equals(id)) {
                if (!item.getLastError().isBlank()) {
                    return "error";
                }
                if (item.getSeen() > 0) {
                    return item.getSeen() + " hit(s)";
                }
            }
        }
        return "";
    }

    private void showSelectedRuleStatus(String id) {
        for (RuleEngine.RuleStatus item : extension.getRules().status()) {
            if (item.getId().equals(id)) {
                status.setText(
                        item.getLastError().isBlank()
                                ? Msg.get(
                                        "crimsonwebsocket.rules.ruleStatus",
                                        item.getId(),
                                        String.valueOf(item.getSeen()),
                                        String.valueOf(item.getFailures()))
                                : Msg.get(
                                        "crimsonwebsocket.rules.ruleError",
                                        item.getId(),
                                        item.getLastError()));
                return;
            }
        }
    }

    private void updateHitStatus() {
        List<RuleEngine.RuleStatus> statuses = extension.getRules().status();
        StringBuilder text = new StringBuilder();
        for (RuleEngine.RuleStatus item : statuses) {
            if (item.getSeen() > 0 || item.getFailures() > 0) {
                if (text.length() > 0) {
                    text.append("; ");
                }
                text.append(item.getId())
                        .append(": ")
                        .append(item.getSeen())
                        .append("/")
                        .append(item.getFailures());
            }
        }
        hits.setText(
                text.length() == 0
                        ? Msg.get("crimsonwebsocket.rules.noHits")
                        : Msg.get("crimsonwebsocket.rules.hits", text.toString()));
        refreshSummary();
    }

    /** Loads the rules of the engine into the table and form. */
    private void reload() {
        if (dirty) {
            int choice =
                    JOptionPane.showConfirmDialog(
                            this,
                            Msg.get("crimsonwebsocket.rules.discard"),
                            Msg.get("crimsonwebsocket.rules.invalid"),
                            JOptionPane.YES_NO_OPTION,
                            JOptionPane.WARNING_MESSAGE);
            if (choice != JOptionPane.YES_OPTION) {
                return;
            }
            dirty = false;
        }
        rows.clear();
        rows.addAll(RuleJson.fromJson(extension.rulesJson()));
        refreshSummary();
        status.setText(Msg.get("crimsonwebsocket.rules.loaded", rows.size()));
        updateHitStatus();
        if (!rows.isEmpty()) {
            loadingSelection = true;
            table.setRowSelectionInterval(0, 0);
            loadingSelection = false;
            loadSelected();
        } else {
            clearEditor();
        }
    }

    /** Sends the table rows to the rule engine. */
    private void apply() {
        if (table.getSelectedRow() >= 0) {
            updateSelected();
        }
        try {
            int count = extension.setRules(RuleJson.toJson(rows));
            dirty = false;
            status.setText(Msg.get("crimsonwebsocket.rules.applied", count));
            refreshSummary();
            updateHitStatus();
        } catch (IllegalArgumentException e) {
            JOptionPane.showMessageDialog(
                    this,
                    e.getMessage(),
                    Msg.get("crimsonwebsocket.rules.invalid"),
                    JOptionPane.ERROR_MESSAGE);
        }
    }
}
