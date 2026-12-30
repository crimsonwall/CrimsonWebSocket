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

import com.crimsonwall.crimsonwebsocket.ui.HintTable;
import com.crimsonwall.crimsonwebsocket.ui.Msg;
import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import com.crimsonwall.crimsonwebsocket.FrameStore;
import com.crimsonwall.crimsonwebsocket.ui.Msg;
import com.crimsonwall.crimsonwebsocket.analyze.PayloadDiff;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.Locale;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPopupMenu;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.DefaultTableModel;

/**
 * Live table of captured frames. A detail pane shows the original payload, the forwarded
 * payload and a diff of the two.
 */
@SuppressWarnings("serial")
public class FramesTab extends JPanel {

    private static final long serialVersionUID = 1L;

    private static final String[] COLUMNS = {
        Msg.get("crimsonwebsocket.frames.col.id"),
        Msg.get("crimsonwebsocket.frames.col.channel"),
        Msg.get("crimsonwebsocket.frames.col.direction"),
        Msg.get("crimsonwebsocket.frames.col.opcode"),
        Msg.get("crimsonwebsocket.frames.col.length"),
        Msg.get("crimsonwebsocket.frames.col.mutated"),
        Msg.get("crimsonwebsocket.frames.col.error"),
        Msg.get("crimsonwebsocket.frames.col.time"),
        Msg.get("crimsonwebsocket.frames.col.type"),
        Msg.get("crimsonwebsocket.frames.col.preview")
    };
    private static final int REFRESH_MS = 1000;

    private final transient FrameStore store;
    private final transient ExtensionCrimsonWebSocket extension;
    private final DefaultTableModel model =
            new DefaultTableModel(COLUMNS, 0) {
                private static final long serialVersionUID = 1L;

                @Override
                public boolean isCellEditable(int row, int column) {
                    return false;
                }

                @Override
                public Class<?> getColumnClass(int column) {
                    switch (column) {
                        case 0:
                            return Long.class;
                        case 1:
                        case 3:
                        case 4:
                            return Integer.class;
                        case 5:
                            return Boolean.class;
                        default:
                            return String.class;
                    }
                }
            };
    private final HintTable table = new HintTable(model);
    private final JTextArea original = textArea();
    private final JTextArea forwarded = textArea();
    private final JTextArea diff = textArea();
    private final JTextField filterField = new JTextField(24);
    private final javax.swing.JCheckBox pauseBox =
            new javax.swing.JCheckBox(Msg.get("crimsonwebsocket.frames.pause"));
    private final javax.swing.JCheckBox autoScrollBox =
            new javax.swing.JCheckBox(Msg.get("crimsonwebsocket.frames.autoscroll"), true);
    private final Timer timer;
    private final Timer filterTimer;
    private long lastId;
    private long lastGeneration;

    /**
     * Creates the tab.
     *
     * @param store the frame store to show
     */
    public FramesTab(FrameStore store) {
        this(store, null);
    }

    /**
     * Creates the tab with an extension for context actions.
     *
     * @param store the frame store to show
     * @param extension owner extension, or null
     */
    public FramesTab(FrameStore store, ExtensionCrimsonWebSocket extension) {
        super(new BorderLayout());
        this.store = store;
        this.extension = extension;
        table.setEmptyText(Msg.get("crimsonwebsocket.frames.empty"));
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoCreateRowSorter(true);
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

        JSplitPane payloads =
                new JSplitPane(
                        JSplitPane.HORIZONTAL_SPLIT,
                        titled(original, Msg.get("crimsonwebsocket.frames.original")),
                        titled(forwarded, Msg.get("crimsonwebsocket.frames.forwarded")));
        payloads.setResizeWeight(0.5);
        JSplitPane detail =
                new JSplitPane(JSplitPane.VERTICAL_SPLIT, payloads, titled(diff, Msg.get("crimsonwebsocket.frames.diff")));
        detail.setResizeWeight(0.6);
        JSplitPane main =
                new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), detail);
        main.setResizeWeight(0.5);
        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        filterField.setToolTipText(Msg.get("crimsonwebsocket.frames.filter.tip"));
        pauseBox.setToolTipText(Msg.get("crimsonwebsocket.frames.pause.tip"));
        autoScrollBox.setToolTipText(Msg.get("crimsonwebsocket.frames.autoscroll.tip"));
        filterBar.add(new JLabel(Msg.get("crimsonwebsocket.frames.filter")));
        filterBar.add(filterField);
        filterBar.add(pauseBox);
        filterBar.add(autoScrollBox);
        filterTimer = new Timer(200, e -> rebuild());
        filterTimer.setRepeats(false);
        filterField.getDocument()
                .addDocumentListener(
                        new DocumentListener() {
                            @Override
                            public void insertUpdate(DocumentEvent e) {
                                filterTimer.restart();
                            }

                            @Override
                            public void removeUpdate(DocumentEvent e) {
                                filterTimer.restart();
                            }

                            @Override
                            public void changedUpdate(DocumentEvent e) {
                                filterTimer.restart();
                            }
                        });
        add(filterBar, BorderLayout.NORTH);
        add(main, BorderLayout.CENTER);

        timer =
                new Timer(
                        REFRESH_MS,
                        e -> {
                            if (!pauseBox.isSelected()) {
                                refresh();
                            }
                        });
        timer.start();
    }

    private static JTextArea textArea() {
        JTextArea area = new JTextArea();
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        return area;
    }

    private static JScrollPane titled(JTextArea area, String title) {
        JScrollPane pane = new JScrollPane(area);
        pane.setBorder(javax.swing.BorderFactory.createTitledBorder(title));
        return pane;
    }

    /** Adds new frames to the table. It also notices when the store was cleared. */
    void refresh() {
        if (store.getGeneration() != lastGeneration) {
            lastGeneration = store.getGeneration();
            model.setRowCount(0);
            lastId = 0;
            clearDetail();
        }
        for (FrameRecord record : store.list(null, lastId, store.getMaxFrames())) {
            if (matchesFilter(record)) {
                addRow(record);
            }
            lastId = record.getId();
        }
        pruneEvictedRows();
        updateEmptyText();
        if (autoScrollBox.isSelected() && model.getRowCount() > 0) {
            int last = table.convertRowIndexToView(model.getRowCount() - 1);
            if (last >= 0) {
                table.scrollRectToVisible(table.getCellRect(last, 0, true));
            }
        }
    }

    /** Removes rows whose frames have been evicted from the bounded store. */
    private void pruneEvictedRows() {
        long oldest = store.getOldestId();
        while (model.getRowCount() > 0) {
            Object value = model.getValueAt(0, 0);
            if (!(value instanceof Number number)) {
                model.removeRow(0);
                continue;
            }
            if (store.size() == 0 || number.longValue() < oldest) {
                model.removeRow(0);
            } else {
                break;
            }
        }
    }

    private void updateEmptyText() {
        table.setEmptyText(
                filterField.getText().trim().isEmpty()
                        ? Msg.get("crimsonwebsocket.frames.empty")
                        : Msg.get("crimsonwebsocket.frames.emptyFilter"));
    }

    private static String directionText(String direction) {
        if ("c2s".equalsIgnoreCase(direction)) {
            return Msg.get("crimsonwebsocket.frames.direction.c2s");
        }
        if ("s2c".equalsIgnoreCase(direction)) {
            return Msg.get("crimsonwebsocket.frames.direction.s2c");
        }
        return direction == null ? "" : direction;
    }

    private void addRow(FrameRecord record) {
        model.addRow(
                new Object[] {
                    record.getId(),
                    record.getChannelId(),
                    directionText(record.getDirection()),
                    record.getOpcode(),
                    record.getLength(),
                    record.isMutated(),
                    record.getError() == null ? "" : record.getError(),
                    timeText(record.getTimestamp()),
                    typeText(record.getOpcode()),
                    preview(record)
                });
    }

    private static String timeText(long timestamp) {
        if (timestamp <= 0) {
            return "";
        }
        return java.time.Instant.ofEpochMilli(timestamp)
                .atZone(java.time.ZoneId.systemDefault())
                .toLocalTime()
                .format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss.SSS"));
    }

    private static String typeText(int opcode) {
        switch (opcode) {
            case 1:
                return Msg.get("crimsonwebsocket.frames.type.text");
            case 2:
                return Msg.get("crimsonwebsocket.frames.type.binary");
            case 8:
                return Msg.get("crimsonwebsocket.frames.type.close");
            case 9:
                return Msg.get("crimsonwebsocket.frames.type.ping");
            case 10:
                return Msg.get("crimsonwebsocket.frames.type.pong");
            default:
                return "Opcode " + opcode;
        }
    }

    private static String preview(FrameRecord record) {
        String text = record.getPayload();
        if (text == null) {
            byte[] raw = record.getRawPayload();
            text = raw == null ? "" : HexDump.of(raw);
        }
        text = text.replace('\n', ' ').replace('\r', ' ');
        return text.length() > 120 ? text.substring(0, 120) + "..." : text;
    }

    private boolean matchesFilter(FrameRecord record) {
        String filter = filterField.getText().trim().toLowerCase(Locale.ROOT);
        if (filter.isEmpty()) {
            return true;
        }
        boolean numeric =
                record.getError() != null
                        && record.getError().toLowerCase(Locale.ROOT).contains(filter);
        String payload = record.getPayload();
        if (payload == null) {
            byte[] raw = record.getRawPayload();
            payload = raw == null ? "" : HexDump.of(raw);
        }
        return numeric
                || payload.toLowerCase(Locale.ROOT).contains(filter)
                || record.getDirection().toLowerCase(Locale.ROOT).contains(filter)
                || directionText(record.getDirection()).toLowerCase(Locale.ROOT).contains(filter)
                || String.valueOf(record.getChannelId()).equals(filter)
                || String.valueOf(record.getOpcode()).equals(filter)
                || typeText(record.getOpcode()).toLowerCase(Locale.ROOT).contains(filter);
    }

    /** Reloads the table from the store with the current filter. */
    private void rebuild() {
        model.setRowCount(0);
        lastId = 0;
        lastGeneration = store.getGeneration();
        clearDetail();
        for (FrameRecord record : store.list(null, 0, store.getMaxFrames())) {
            if (matchesFilter(record)) {
                addRow(record);
            }
            lastId = record.getId();
        }
        updateEmptyText();
    }

    /** Clears the table. The next refresh loads the store again. */
    public void reset() {
        Runnable action =
                () -> {
                    model.setRowCount(0);
                    lastId = 0;
                    lastGeneration = store.getGeneration();
                    clearDetail();
                    updateEmptyText();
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

    /**
     * Selects the row of a frame, when the table holds it.
     *
     * @param frameId the frame id
     */
    public void select(long frameId) {
        refresh();
        for (int row = 0; row < model.getRowCount(); row++) {
            if (((Number) model.getValueAt(row, 0)).longValue() == frameId) {
                int view = table.convertRowIndexToView(row);
                table.getSelectionModel().setSelectionInterval(view, view);
                table.scrollRectToVisible(table.getCellRect(view, 0, true));
                return;
            }
        }
    }

    private void maybePopup(MouseEvent e) {
        if (!e.isPopupTrigger() || extension == null) {
            return;
        }
        int view = table.rowAtPoint(e.getPoint());
        if (view < 0) {
            return;
        }
        table.getSelectionModel().setSelectionInterval(view, view);
        FrameRecord record = selectedRecord();
        if (record == null) {
            return;
        }
        JPopupMenu menu = new JPopupMenu();
        JMenuItem composer =
                new JMenuItem(Msg.get("crimsonwebsocket.frames.menu.composer"));
        composer.addActionListener(
                ev ->
                        extension.sendToComposer(
                                record.getChannelId(),
                                record.getDirection(),
                                payloadForComposer(record),
                                record.getOpcode()));
        menu.add(composer);
        JMenuItem fuzzer =
                new JMenuItem(Msg.get("crimsonwebsocket.frames.menu.fuzzer"));
        fuzzer.setEnabled(record.getPayload() != null);
        fuzzer.addActionListener(ev -> sendToFuzzer(record));
        menu.add(fuzzer);
        JMenuItem active =
                new JMenuItem(Msg.get("crimsonwebsocket.frames.menu.active"));
        active.addActionListener(ev -> extension.sendToActiveTests(record.getChannelId()));
        menu.add(active);
        menu.addSeparator();
        JMenuItem copyPayload = new JMenuItem(Msg.get("crimsonwebsocket.frames.menu.copyPayload"));
        copyPayload.addActionListener(ev -> copy(payloadForComposer(record)));
        menu.add(copyPayload);
        JMenuItem copyForwarded =
                new JMenuItem(Msg.get("crimsonwebsocket.frames.menu.copyForwarded"));
        copyForwarded.addActionListener(
                ev ->
                        copy(
                                record.getForwarded() == null
                                        ? payloadForComposer(record)
                                        : record.getForwarded()));
        menu.add(copyForwarded);
        menu.show(e.getComponent(), e.getX(), e.getY());
    }

    private FrameRecord selectedRecord() {
        int view = table.getSelectedRow();
        if (view < 0) {
            return null;
        }
        Object value = model.getValueAt(table.convertRowIndexToModel(view), 0);
        if (!(value instanceof Number number)) {
            return null;
        }
        return store.get(number.longValue());
    }

    private void sendToFuzzer(FrameRecord record) {
        if (record.getPayload() == null) {
            return;
        }
        String url = null;
        if (extension.findChannel(record.getChannelId()) != null) {
            url = extension.findChannel(record.getChannelId()).getUrl();
        }
        extension.sendToFuzzer(record.getChannelId(), url, record.getPayload());
    }

    private static String payloadForComposer(FrameRecord record) {
        if (record.getPayload() != null) {
            return record.getPayload();
        }
        byte[] raw = record.getRawPayload();
        return raw == null
                ? ""
                : java.util.Base64.getEncoder().encodeToString(raw);
    }

    private void copy(String text) {
        Toolkit.getDefaultToolkit()
                .getSystemClipboard()
                .setContents(new StringSelection(text == null ? "" : text), null);
    }

    private void clearDetail() {
        original.setText("");
        forwarded.setText("");
        diff.setText("");
    }

    private void showSelected() {
        int view = table.getSelectedRow();
        if (view < 0) {
            clearDetail();
            return;
        }
        long id = ((Number) model.getValueAt(table.convertRowIndexToModel(view), 0)).longValue();
        FrameRecord record = store.get(id);
        if (record == null) {
            clearDetail();
            return;
        }
        String first = text(record, record.getPayload());
        String second = text(record, record.getForwarded());
        original.setText(first);
        forwarded.setText(second);
        diff.setText(PayloadDiff.diff(first, second));
        original.setCaretPosition(0);
    }

    /** Returns the payload text. A binary frame shows a hex dump of the raw bytes. */
    private static String text(FrameRecord record, String payload) {
        if (payload != null) {
            return payload;
        }
        byte[] raw = record.getRawPayload();
        return raw == null ? "" : HexDump.of(raw);
    }
}
