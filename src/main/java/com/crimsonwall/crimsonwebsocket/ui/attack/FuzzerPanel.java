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
package com.crimsonwall.crimsonwebsocket.ui.attack;

import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.active.ActiveWsClient;
import com.crimsonwall.crimsonwebsocket.active.HandshakeCapture;
import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import com.crimsonwall.crimsonwebsocket.analyze.PayloadDiff;
import com.crimsonwall.crimsonwebsocket.fuzz.ConsentGate;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzResult;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzVerdict;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzTarget;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import com.crimsonwall.crimsonwebsocket.profile.ProfileLoader;
import com.crimsonwall.crimsonwebsocket.protocol.ProtocolDecoders;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioOptions;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioResult;
import com.crimsonwall.crimsonwebsocket.scenario.ScanControl;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioRunner;
import com.crimsonwall.crimsonwebsocket.ui.HintTable;
import com.crimsonwall.crimsonwebsocket.ui.Msg;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingWorker;
import javax.swing.table.DefaultTableModel;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;

/**
 * Fuzzer tab. Targets one field in a template frame and runs a payload set.
 *
 * <p>This tab opens its own connection through {@link ActiveWsClient}. It shows each payload
 * next to the oracle verdict and all signals it earned.
 */
@SuppressWarnings("serial")
public final class FuzzerPanel extends JPanel {

    private final ExtensionCrimsonWebSocket extension;

    private static final class ChannelChoice {
        final int id;
        final String url;
        final String text;

        ChannelChoice(int id, String url, String text) {
            this.id = id;
            this.url = url;
            this.text = text;
        }

        @Override
        public String toString() {
            return text;
        }
    }

    private static final class PayloadSetChoice {
        final String name;
        final int count;
        final boolean destructive;
        final String preview;

        PayloadSetChoice(String name, List<String> payloads) {
            this.name = name;
            this.count = payloads == null ? 0 : payloads.size();
            this.preview =
                    payloads == null
                            ? ""
                            : payloads.stream()
                                    .limit(3)
                                    .map(p -> p.length() > 40 ? p.substring(0, 40) + "..." : p)
                                    .reduce((a, b) -> a + " | " + b)
                                    .orElse("");
            boolean unsafe = "oversized".equalsIgnoreCase(name);
            if (!unsafe && payloads != null) {
                for (String payload : payloads) {
                    if (payload.getBytes(java.nio.charset.StandardCharsets.UTF_8).length
                            > 65_536) {
                        unsafe = true;
                        break;
                    }
                }
            }
            this.destructive = unsafe;
        }

        @Override
        public String toString() {
            return name
                    + " ("
                    + count
                    + ")"
                    + (destructive
                            ? " · " + Msg.get("crimsonwebsocket.fuzzer.set.destructive")
                            : " · " + Msg.get("crimsonwebsocket.fuzzer.set.safe"));
        }
    }

    private final JTextField uriField = new JTextField("ws://localhost:8080/ws");
    private final JComboBox<ChannelChoice> channelBox = new JComboBox<>();
    private final JTextArea templateArea = new JTextArea("{\"q\":\"CW-SAMPLE\"}", 4, 40);
    private final JTextArea setupArea = new JTextArea("[]", 2, 40);
    private final JComboBox<String> modeBox = new JComboBox<>(new String[] {"jsonPath", "regex"});
    private final JTextField targetField = new JTextField("q");
    private final JComboBox<PayloadSetChoice> payloadSetBox = new JComboBox<>();
    private final JTextField oastField = new JTextField("");
    private final JCheckBox mutationBox =
            new JCheckBox(Msg.get("crimsonwebsocket.fuzzer.mutations"), false);
    private final JCheckBox destructiveConsentBox =
            new JCheckBox(Msg.get("crimsonwebsocket.fuzzer.consent"));
    private final JCheckBox insecureTlsBox =
            new JCheckBox(Msg.get("crimsonwebsocket.active.insecureTls"));
    private final JButton runButton = new JButton(Msg.get("crimsonwebsocket.fuzzer.run"));
    private final JButton stopButton = new JButton(Msg.get("crimsonwebsocket.fuzzer.stop"));
    private final JCheckBox onlyInterestingBox =
            new JCheckBox(Msg.get("crimsonwebsocket.fuzzer.onlyInteresting"), true);
    private final JLabel statusLabel = new JLabel(Msg.get("crimsonwebsocket.fuzzer.ready"));
    private volatile ScanControl currentControl;
    private final DefaultTableModel tableModel =
            new DefaultTableModel(
                    new Object[] {
                        Msg.get("crimsonwebsocket.fuzzer.col.payload"),
                        Msg.get("crimsonwebsocket.fuzzer.col.verdict"),
                        Msg.get("crimsonwebsocket.fuzzer.col.signals"),
                        Msg.get("crimsonwebsocket.fuzzer.col.elapsed")
                    },
                    0) {
                private static final long serialVersionUID = 1L;

                @Override
                public boolean isCellEditable(int row, int column) {
                    return false;
                }
            };
    private final JTextArea diffArea = new JTextArea();

    // Results of the last run. A table row index is also the list index.
    private transient List<FuzzResult> lastResults = List.of();
    private transient List<FuzzResult> visibleResults = List.of();

    // Channel whose captured handshake gives the headers. A value below zero means none.
    private volatile int channelId = -1;
    private volatile boolean running;
    private boolean updatingChannel;

    /**
     * Creates the fuzzer tab.
     *
     * @param extension owner extension, used to read the default profile location
     */
    public FuzzerPanel(ExtensionCrimsonWebSocket extension) {
        super(new BorderLayout());
        this.extension = extension;
        templateArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        templateArea.setToolTipText(Msg.get("crimsonwebsocket.fuzzer.template.tip"));
        setupArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        setupArea.setToolTipText(Msg.get("crimsonwebsocket.fuzzer.setup.tip"));
        uriField.setToolTipText(Msg.get("crimsonwebsocket.fuzzer.uri.tip"));
        oastField.setToolTipText(Msg.get("crimsonwebsocket.fuzzer.oast.tip"));
        mutationBox.setToolTipText(Msg.get("crimsonwebsocket.fuzzer.mutations.tip"));
        insecureTlsBox.setToolTipText(Msg.get("crimsonwebsocket.active.insecureTls.tip"));

        JPanel form = new JPanel(new GridLayout(0, 2, 4, 4));
        JPanel channelRow = new JPanel(new BorderLayout(4, 0));
        channelRow.add(channelBox, BorderLayout.CENTER);
        JButton refreshChannels =
                new JButton(Msg.get("crimsonwebsocket.active.channel.refresh"));
        refreshChannels.addActionListener(e -> refreshChannels(channelId));
        channelRow.add(refreshChannels, BorderLayout.EAST);
        form.add(new JLabel(Msg.get("crimsonwebsocket.active.channel")));
        form.add(channelRow);
        channelBox.addActionListener(
                e -> {
                    if (updatingChannel) {
                        return;
                    }
                    ChannelChoice choice = (ChannelChoice) channelBox.getSelectedItem();
                    if (choice == null) {
                        return;
                    }
                    channelId = choice.id;
                    if (choice.url != null && !choice.url.isBlank()) {
                        uriField.setText(choice.url);
                    }
                    extension.setSelectedChannelId(choice.id);
                });
        refreshChannels(-1);
        form.add(new JLabel(Msg.get("crimsonwebsocket.fuzzer.uri")));
        form.add(uriField);
        form.add(new JLabel(Msg.get("crimsonwebsocket.fuzzer.template")));
        form.add(new JScrollPane(templateArea));
        form.add(new JLabel(Msg.get("crimsonwebsocket.fuzzer.mode")));
        form.add(modeBox);
        JPanel targetRow = new JPanel(new BorderLayout(4, 0));
        targetRow.add(targetField, BorderLayout.CENTER);
        JButton pickTarget = new JButton(Msg.get("crimsonwebsocket.fuzzer.pickTarget"));
        pickTarget.setToolTipText(Msg.get("crimsonwebsocket.fuzzer.pickTarget.tip"));
        pickTarget.addActionListener(e -> showTargetPicker(pickTarget));
        targetRow.add(pickTarget, BorderLayout.EAST);
        form.add(new JLabel(Msg.get("crimsonwebsocket.fuzzer.target")));
        form.add(targetRow);
        form.add(new JLabel(Msg.get("crimsonwebsocket.fuzzer.set")));
        form.add(payloadSetBox);
        form.add(new JLabel(Msg.get("crimsonwebsocket.fuzzer.setup")));
        form.add(new JScrollPane(setupArea));
        form.add(new JLabel(Msg.get("crimsonwebsocket.fuzzer.oast")));
        form.add(oastField);
        form.add(new JLabel(Msg.get("crimsonwebsocket.fuzzer.mutations")));
        form.add(mutationBox);
        JPanel destructive =
                new JPanel(new FlowLayout(FlowLayout.LEFT, 2, 2));
        Color danger = javax.swing.UIManager.getColor("Actions.Red");
        if (danger == null) {
            danger = new Color(180, 30, 30);
        }
        destructive.setBorder(
                BorderFactory.createTitledBorder(
                        BorderFactory.createLineBorder(danger),
                        Msg.get("crimsonwebsocket.fuzzer.destructiveArea")));
        destructive.add(destructiveConsentBox);
        destructiveConsentBox.setToolTipText(Msg.get("crimsonwebsocket.fuzzer.consent.tip"));
        form.add(destructive);
        form.add(insecureTlsBox);
        loadPayloadSets();
        extension.addProfileListener(
                () -> javax.swing.SwingUtilities.invokeLater(this::loadPayloadSets));

        runButton.addActionListener(e -> runFuzz());
        runButton.setToolTipText(Msg.get("crimsonwebsocket.fuzzer.run.tip"));
        stopButton.addActionListener(e -> stopFuzz());
        stopButton.setEnabled(false);
        stopButton.setToolTipText(Msg.get("crimsonwebsocket.fuzzer.stop.tip"));
        payloadSetBox.addActionListener(e -> updatePayloadSetTooltip());
        onlyInterestingBox.setToolTipText(Msg.get("crimsonwebsocket.fuzzer.onlyInteresting.tip"));
        onlyInterestingBox.addActionListener(e -> rebuildResultTable());

        HintTable table = new HintTable(tableModel);
        table.setEmptyText(Msg.get("crimsonwebsocket.fuzzer.empty"));

        // Show the change between the baseline reply and the payload reply for the selected row.
        diffArea.setEditable(false);
        diffArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        diffArea.setText(Msg.get("crimsonwebsocket.fuzzer.diff.none"));
        JScrollPane diffPane = new JScrollPane(diffArea);
        diffPane.setBorder(
                BorderFactory.createTitledBorder(Msg.get("crimsonwebsocket.fuzzer.diff")));
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting()) {
                                showDiff(table.getSelectedRow());
                            }
                        });
        JSplitPane center =
                new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), diffPane);
        center.setResizeWeight(0.6);
        JPanel bottom = new JPanel(new BorderLayout(4, 0));
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        actions.add(runButton);
        actions.add(stopButton);
        actions.add(onlyInterestingBox);
        bottom.add(actions, BorderLayout.WEST);
        bottom.add(statusLabel, BorderLayout.CENTER);

        add(form, BorderLayout.NORTH);
        add(center, BorderLayout.CENTER);
        add(bottom, BorderLayout.SOUTH);
    }

    /** Reloads the channel selector. */
    public void refreshChannels(int selectId) {
        ChannelChoice current = (ChannelChoice) channelBox.getSelectedItem();
        int wanted = selectId >= 0 ? selectId : current == null ? -1 : current.id;
        updatingChannel = true;
        try {
            channelBox.removeAllItems();
            channelBox.addItem(
                    new ChannelChoice(-1, null, Msg.get("crimsonwebsocket.active.channel.none")));
            ChannelChoice chosen = null;
            for (WebSocketChannelDTO channel : extension.allChannels()) {
                if (channel.getId() == null) {
                    continue;
                }
                String url = channel.getUrl();
                try {
                    url = HandshakeCapture.toWsUri(url).toString();
                } catch (RuntimeException ignored) {
                    // Keep the captured URL.
                }
                String status =
                        channel.isConnected()
                                ? " (" + Msg.get("crimsonwebsocket.toolbar.live") + ")"
                                : " (" + Msg.get("crimsonwebsocket.toolbar.closed") + ")";
                ChannelChoice choice =
                        new ChannelChoice(
                                channel.getId(), url, channel.getId() + " - " + url + status);
                channelBox.addItem(choice);
                if (channel.getId() == wanted) {
                    chosen = choice;
                }
            }
            if (chosen != null) {
                channelBox.setSelectedItem(chosen);
            }
        } finally {
            updatingChannel = false;
        }
    }

    /** Selects a channel id and updates the URI field. */
    public void selectChannel(int id) {
        refreshChannels(id);
        ChannelChoice selected = (ChannelChoice) channelBox.getSelectedItem();
        if (selected != null && selected.id == id) {
            channelId = selected.id;
            if (selected.url != null && !selected.url.isBlank()) {
                uriField.setText(selected.url);
            }
        } else {
            channelId = id;
        }
    }

    /**
     * Fills the form from a captured frame. The popup menu calls this method.
     *
     * @param channel channel id, or a value below zero when unknown
     * @param url channel URL, or null to keep the current URI
     * @param template frame payload to use as the template
     */
    public void prefill(int channel, String url, String template) {
        this.channelId = channel;
        if (url != null && !url.isBlank()) {
            try {
                uriField.setText(HandshakeCapture.toWsUri(url).toString());
            } catch (RuntimeException e) {
                uriField.setText(url);
            }
        }
        refreshChannels(channel);
        if (template != null) {
            templateArea.setText(template);
            try {
                templateArea.setText(JsonText.pretty(ProtocolDecoders.jsonPayload(template)));
            } catch (RuntimeException ignored) {
                // Keep the captured template as it is.
            }
        }
        loadPayloadSets();
    }

    /** Fills the payload set list from the active profile. */
    private void loadPayloadSets() {
        Object selected = payloadSetBox.getSelectedItem();
        String selectedName =
                selected instanceof PayloadSetChoice choice ? choice.name : String.valueOf(selected);
        payloadSetBox.removeAllItems();
        Profile profile = extension.getActiveProfile();
        if (profile == null) {
            try {
                profile = ProfileLoader.fromResource("owasp-default");
            } catch (IOException e) {
                return;
            }
        }
        for (var entry : profile.getPayloadSets().entrySet()) {
            payloadSetBox.addItem(new PayloadSetChoice(entry.getKey(), entry.getValue()));
        }
        if (selectedName != null) {
            for (int i = 0; i < payloadSetBox.getItemCount(); i++) {
                PayloadSetChoice choice = payloadSetBox.getItemAt(i);
                if (choice.name.equals(selectedName)) {
                    payloadSetBox.setSelectedIndex(i);
                    break;
                }
            }
        }
        updatePayloadSetTooltip();
    }

    private void updatePayloadSetTooltip() {
        Object selected = payloadSetBox.getSelectedItem();
        if (selected instanceof PayloadSetChoice choice) {
            payloadSetBox.setToolTipText(
                    Msg.get(
                            "crimsonwebsocket.fuzzer.set.tip",
                            choice.name,
                            String.valueOf(choice.count),
                            choice.preview));
        }
    }

    /** Shows a popup with scalar JSON paths found in the template. */
    private void showTargetPicker(JButton anchor) {
        JPopupMenu menu = new JPopupMenu();
        List<String> paths = findPaths(templateArea.getText());
        if (paths.isEmpty()) {
            JMenuItem none = new JMenuItem(Msg.get("crimsonwebsocket.fuzzer.pickTarget.none"));
            none.setEnabled(false);
            menu.add(none);
        } else {
            for (String path : paths) {
                JMenuItem item = new JMenuItem(path);
                item.addActionListener(
                        e -> {
                            modeBox.setSelectedItem("jsonPath");
                            targetField.setText(path);
                        });
                menu.add(item);
            }
        }
        menu.show(anchor, 0, anchor.getHeight());
    }

    private static List<String> findPaths(String template) {
        Set<String> out = new LinkedHashSet<>();
        if (template == null || template.isBlank()) {
            return List.of();
        }
        String body = ProtocolDecoders.jsonPayload(template);
        if (body == null) {
            return List.of();
        }
        try {
            JsonText.Node root = JsonText.parse(body.trim());
            collectPaths(root, "", out, 0);
        } catch (RuntimeException ignored) {
            // No JSON paths.
        }
        return new ArrayList<>(out);
    }

    private static void collectPaths(
            JsonText.Node node, String prefix, Set<String> out, int depth) {
        if (node == null || depth > 4 || out.size() >= 100) {
            return;
        }
        if (node.isObject()) {
            for (JsonText.Entry entry : node.getEntries()) {
                String path = prefix.isEmpty() ? entry.getKey() : prefix + "." + entry.getKey();
                JsonText.Node value = entry.getValue();
                if (value.isObject()) {
                    collectPaths(value, path, out, depth + 1);
                } else if (value.isArray()) {
                    for (int i = 0; i < Math.min(5, value.getElements().size()); i++) {
                        JsonText.Node element = value.getElements().get(i);
                        String indexPath = path + "[" + i + "]";
                        if (element.isObject()) {
                            collectPaths(element, indexPath, out, depth + 1);
                        } else if (!element.isNull()) {
                            out.add(indexPath);
                        }
                    }
                } else if (!value.isNull()) {
                    out.add(path);
                }
            }
        } else if (node.isArray()) {
            for (int i = 0; i < Math.min(5, node.getElements().size()); i++) {
                JsonText.Node element = node.getElements().get(i);
                String path = "[" + i + "]";
                if (element.isObject()) {
                    collectPaths(element, path, out, depth + 1);
                } else if (!element.isNull()) {
                    out.add(path);
                }
            }
        }
    }

    /** Shows the diff of the selected result against the baseline reply. */
    private void showDiff(int row) {
        if (row < 0 || row >= visibleResults.size()) {
            diffArea.setText(Msg.get("crimsonwebsocket.fuzzer.diff.none"));
            return;
        }
        FuzzResult result = visibleResults.get(row);
        diffArea.setText(PayloadDiff.diff(result.getBaselineText(), result.getReplyText()));
        diffArea.setCaretPosition(0);
    }

    private void stopFuzz() {
        ScanControl control = currentControl;
        if (control != null) {
            control.cancel();
            statusLabel.setText(Msg.get("crimsonwebsocket.fuzzer.stopping"));
        }
    }

    private void rebuildResultTable() {
        tableModel.setRowCount(0);
        List<FuzzResult> filtered = new ArrayList<>();
        for (FuzzResult result : lastResults) {
            if (!onlyInterestingBox.isSelected() || result.isInteresting()) {
                filtered.add(result);
            }
        }
        visibleResults = filtered;
        for (FuzzResult result : filtered) {
            String signals =
                    result.getSignals().stream()
                            .map(FuzzerPanel::friendlyVerdict)
                            .reduce((a, b) -> a + ", " + b)
                            .orElse("");
            tableModel.addRow(
                    new Object[] {
                        result.getPayload(),
                        friendlyVerdict(result.getVerdict()),
                        signals,
                        result.getElapsedMs()
                    });
        }
        diffArea.setText(Msg.get("crimsonwebsocket.fuzzer.diff.none"));
    }

    private static String friendlyVerdict(FuzzVerdict verdict) {
        if (verdict == null) {
            return "";
        }
        switch (verdict) {
            case REFLECTED:
                return Msg.get("crimsonwebsocket.fuzzer.verdict.reflected");
            case ERROR_MATCH:
                return Msg.get("crimsonwebsocket.fuzzer.verdict.error");
            case CONNECTION_CLOSED:
                return Msg.get("crimsonwebsocket.fuzzer.verdict.closed");
            case TIMING:
                return Msg.get("crimsonwebsocket.fuzzer.verdict.timing");
            case DIFFERENTIAL:
                return Msg.get("crimsonwebsocket.fuzzer.verdict.different");
            case NO_REPLY:
                return Msg.get("crimsonwebsocket.fuzzer.verdict.noReply");
            case NONE:
            default:
                return Msg.get("crimsonwebsocket.fuzzer.verdict.none");
        }
    }

    private void runFuzz() {
        if (running) {
            return;
        }
        running = true;
        runButton.setEnabled(false);
        statusLabel.setText(Msg.get("crimsonwebsocket.fuzzer.running"));
        tableModel.setRowCount(0);
        lastResults = List.of();
        visibleResults = List.of();
        diffArea.setText(Msg.get("crimsonwebsocket.fuzzer.diff.none"));
        int channel = channelId;
        String uriText = uriField.getText().trim();
        String template = templateArea.getText();
        String setupText = setupArea.getText().trim();
        String mode = (String) modeBox.getSelectedItem();
        String expression = targetField.getText().trim();
        Object selectedSet = payloadSetBox.getSelectedItem();
        String setName = selectedSet instanceof PayloadSetChoice choice ? choice.name : null;
        String oast = oastField.getText().trim();
        boolean consent = destructiveConsentBox.isSelected();
        boolean mutation = mutationBox.isSelected();
        boolean insecure = insecureTlsBox.isSelected();
        ScanControl control = new ScanControl();
        currentControl = control;
        stopButton.setEnabled(true);
        // Keep each result. A stopped run shows the results that it has.
        List<FuzzResult> partial = Collections.synchronizedList(new ArrayList<>());

        new SwingWorker<ScenarioResult, Void>() {
            @Override
            protected ScenarioResult doInBackground() throws Exception {
                HandshakeContext captured =
                        channel >= 0
                                ? HandshakeCapture.forChannel(extension, channel).orElse(null)
                                : null;
                if (channel >= 0 && captured == null) {
                    throw new IllegalArgumentException(
                            Msg.get(
                                    "crimsonwebsocket.active.noHandshake",
                                    String.valueOf(channel)));
                }
                // A different host drops the captured credentials.
                HandshakeContext context = HandshakeCapture.merge(captured, uriText, null, null, null);
                if (context == null) {
                    throw new IllegalArgumentException(Msg.get("crimsonwebsocket.active.noTarget"));
                }
                FuzzTarget target =
                        "jsonPath".equals(mode)
                                ? FuzzTarget.jsonPath(expression)
                                : FuzzTarget.regex(expression);
                Profile profile = extension.getActiveProfile();
                if (profile == null) {
                    profile = ProfileLoader.fromResource("owasp-default");
                }
                if (setName == null) {
                    throw new IllegalArgumentException(
                            Msg.get("crimsonwebsocket.fuzzer.noSet"));
                }
                ScenarioOptions.Builder builder =
                        ScenarioOptions.builder()
                                .fuzzTemplate(template)
                                .fuzzTarget(target)
                                .addPayloadSet(setName)
                                .consentGate(new ConsentGate(consent))
                                .scanControl(control)
                                .mutationFuzzing(mutation)
                                .replyTimeout(Duration.ofSeconds(5));
                if (!setupText.isEmpty()) {
                    builder.setupFrames(setupText);
                }
                if (!oast.isEmpty()) {
                    builder.oastCallback(oast);
                }
                ActiveWsClient client = new ActiveWsClient(Duration.ofSeconds(10), insecure);
                return new ScenarioRunner(client, extension.getFindingSink())
                        .onFuzzResult(partial::add)
                        .run(context, channel, profile, builder.build());
            }

            @Override
            protected void done() {
                running = false;
                runButton.setEnabled(true);
                stopButton.setEnabled(false);
                currentControl = null;
                try {
                    ScenarioResult scenario = get();
                    lastResults = scenario.getFuzzResults();
                    rebuildResultTable();
                    if (!scenario.getWarnings().isEmpty()) {
                        String warnings = String.join(" | ", scenario.getWarnings());
                        statusLabel.setText(
                                Msg.get("crimsonwebsocket.fuzzer.warnings", warnings));
                        statusLabel.setToolTipText(warnings);
                    } else {
                        statusLabel.setToolTipText(null);
                        statusLabel.setText(
                                Msg.get(
                                        "crimsonwebsocket.fuzzer.done",
                                        String.valueOf(lastResults.size())));
                    }
                } catch (Exception e) {
                    Throwable root = e;
                    while (root.getCause() != null) {
                        root = root.getCause();
                    }
                    if (root instanceof ScanControl.CancelledException) {
                        statusLabel.setText(Msg.get("crimsonwebsocket.fuzzer.stopped"));
                        lastResults = List.copyOf(partial);
                        rebuildResultTable();
                        return;
                    }
                    statusLabel.setText(Msg.get("crimsonwebsocket.fuzzer.failed.short"));
                    JOptionPane.showMessageDialog(
                            FuzzerPanel.this,
                            Msg.get("crimsonwebsocket.fuzzer.failed", rootMessage(e)),
                            Msg.get("crimsonwebsocket.fuzzer.title"),
                            JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private static String rootMessage(Throwable error) {
        Throwable current = error;
        while (current.getCause() != null) {
            current = current.getCause();
        }
        return current.getMessage() == null ? current.toString() : current.getMessage();
    }
}
