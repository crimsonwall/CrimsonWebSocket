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
import com.crimsonwall.crimsonwebsocket.active.ActiveWsClient;
import com.crimsonwall.crimsonwebsocket.active.HandshakeCapture;
import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import com.crimsonwall.crimsonwebsocket.active.SafetyGate;
import com.crimsonwall.crimsonwebsocket.active.SessionLifeChecker;
import com.crimsonwall.crimsonwebsocket.fuzz.ConsentGate;
import com.crimsonwall.crimsonwebsocket.fuzz.DestructiveTestResult;
import com.crimsonwall.crimsonwebsocket.fuzz.DestructiveTests;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import com.crimsonwall.crimsonwebsocket.profile.ProfileLoader;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioOptions;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioResult;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioRunner;
import com.crimsonwall.crimsonwebsocket.ui.HintTable;
import com.crimsonwall.crimsonwebsocket.ui.Msg;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Color;
import java.awt.GridLayout;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.BoxLayout;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import javax.swing.table.DefaultTableModel;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;

/**
 * Active tests tab. Runs the CSWSH, origin, transport and authorization matrix.
 *
 * <p>This tab opens its own connections through {@link ActiveWsClient}. It never sends a real
 * user's identity; the foreign credential field takes only a value built for testing.
 */
@SuppressWarnings("serial")
public final class ActiveTestsPanel extends JPanel {

    private final ExtensionCrimsonWebSocket extension;

    // The manual fields stay empty at start. A filled field replaces the captured value.
    private final JTextField uriField = new JTextField("");
    private final JTextField originField = new JTextField("");
    private final JTextField credentialHeaderField = new JTextField("Cookie");
    private final JTextField credentialValueField = new JTextField("");
    private final JTextField foreignCredentialField = new JTextField("");
    private final JTextField roleCredentialsField = new JTextField("");
    private final JCheckBox cswshBox =
            new JCheckBox(Msg.get("crimsonwebsocket.active.cswsh"), true);
    private final JCheckBox transportBox =
            new JCheckBox(Msg.get("crimsonwebsocket.active.transport"), true);
    private final JCheckBox sensitiveBox =
            new JCheckBox(Msg.get("crimsonwebsocket.active.sensitive"), false);
    private final JCheckBox authReplayBox =
            new JCheckBox(Msg.get("crimsonwebsocket.active.authReplay"), true);
    private final JCheckBox insecureTlsBox =
            new JCheckBox(Msg.get("crimsonwebsocket.active.insecureTls"), false);
    private final JCheckBox changeIdsBox =
            new JCheckBox(Msg.get("crimsonwebsocket.active.changeIds"), false);
    private final JCheckBox writeReplayBox =
            new JCheckBox(Msg.get("crimsonwebsocket.active.allowWrites"), false);
    private final JTextField logoutUrlField = new JTextField("");
    private final JTextField logoutMethodField = new JTextField("GET");
    private final JTextField probeField = new JTextField(SessionLifeChecker.DEFAULT_PROBE);
    private final JComboBox<String> destructiveTypeBox =
            new JComboBox<>(new String[] {"flood", "oversized", "exhaustion"});
    private final JTextField destructiveCountField = new JTextField("50");
    private final JTextField destructiveSizeField = new JTextField("65536");
    private final JCheckBox destructiveConsentBox =
            new JCheckBox(Msg.get("crimsonwebsocket.active.destructiveConsent"), false);
    private final JButton runButton = new JButton(Msg.get("crimsonwebsocket.active.run"));
    private final JButton logoutButton =
            new JButton(Msg.get("crimsonwebsocket.active.logoutRun"));
    private final JButton destructiveButton =
            new JButton(Msg.get("crimsonwebsocket.active.destructiveRun"));
    private final JLabel statusLabel = new JLabel(" ");
    private volatile boolean running;
    private boolean updatingChannels;
    private final DefaultTableModel tableModel =
            new DefaultTableModel(
                    new Object[] {
                        Msg.get("crimsonwebsocket.active.col.check"),
                        Msg.get("crimsonwebsocket.active.col.severity"),
                        Msg.get("crimsonwebsocket.active.col.title"),
                        Msg.get("crimsonwebsocket.active.col.evidence")
                    },
                    0) {
                private static final long serialVersionUID = 1L;

                @Override
                public boolean isCellEditable(int row, int column) {
                    return false;
                }
            };
    private final DefaultTableModel matrixModel =
            new DefaultTableModel(
                    new Object[] {
                        Msg.get("crimsonwebsocket.active.col.variant"),
                        Msg.get("crimsonwebsocket.active.col.verdict"),
                        Msg.get("crimsonwebsocket.active.col.httpStatus"),
                        Msg.get("crimsonwebsocket.active.col.detail")
                    },
                    0) {
                private static final long serialVersionUID = 1L;

                @Override
                public boolean isCellEditable(int row, int column) {
                    return false;
                }
            };
    private final DefaultTableModel authModel =
            new DefaultTableModel(
                    new Object[] {
                        Msg.get("crimsonwebsocket.active.col.frame"),
                        Msg.get("crimsonwebsocket.active.col.status"),
                        Msg.get("crimsonwebsocket.active.col.detail")
                    },
                    0) {
                private static final long serialVersionUID = 1L;

                @Override
                public boolean isCellEditable(int row, int column) {
                    return false;
                }
            };
    private final JTabbedPane resultTabs = new JTabbedPane();

    /** One entry of the channel list. An id below zero means no channel. */
    private static final class ChannelItem {
        final int id;
        final String text;

        ChannelItem(int id, String text) {
            this.id = id;
            this.text = text;
        }

        @Override
        public String toString() {
            return text;
        }
    }

    private final JComboBox<ChannelItem> channelBox = new JComboBox<>();

    /**
     * Creates the active tests tab.
     *
     * @param extension owner extension, used for the finding sink
     */
    public ActiveTestsPanel(ExtensionCrimsonWebSocket extension) {
        super(new BorderLayout());
        this.extension = extension;

        JPanel fields = new JPanel(new GridLayout(0, 4, 4, 4));
        fields.add(new JLabel(Msg.get("crimsonwebsocket.active.channel")));
        fields.add(channelBox);
        channelBox.addActionListener(
                e -> {
                    if (updatingChannels) {
                        return;
                    }
                    ChannelItem selected = (ChannelItem) channelBox.getSelectedItem();
                    if (selected != null) {
                        extension.setSelectedChannelId(selected.id);
                    }
                });
        fields.add(new JLabel(Msg.get("crimsonwebsocket.active.uri")));
        fields.add(uriField);
        fields.add(new JLabel(Msg.get("crimsonwebsocket.active.origin")));
        fields.add(originField);
        fields.add(new JLabel(Msg.get("crimsonwebsocket.active.credHeader")));
        fields.add(credentialHeaderField);
        fields.add(new JLabel(Msg.get("crimsonwebsocket.active.credValue")));
        fields.add(credentialValueField);
        fields.add(new JLabel(Msg.get("crimsonwebsocket.active.foreign")));
        fields.add(foreignCredentialField);
        fields.add(new JLabel(Msg.get("crimsonwebsocket.active.roles")));
        fields.add(roleCredentialsField);
        JButton refreshButton = new JButton(Msg.get("crimsonwebsocket.active.channel.refresh"));
        refreshButton.addActionListener(e -> refreshChannels(-1));
        fields.add(refreshButton);
        fields.add(new JLabel());
        uriField.setToolTipText(Msg.get("crimsonwebsocket.active.uri.tip"));
        originField.setToolTipText(Msg.get("crimsonwebsocket.active.origin.tip"));
        credentialHeaderField.setToolTipText(Msg.get("crimsonwebsocket.active.credHeader.tip"));
        credentialValueField.setToolTipText(Msg.get("crimsonwebsocket.active.credValue.tip"));
        foreignCredentialField.setToolTipText(Msg.get("crimsonwebsocket.active.foreign.tip"));
        roleCredentialsField.setToolTipText(Msg.get("crimsonwebsocket.active.roles.tip"));

        JPanel options = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        options.add(cswshBox);
        options.add(transportBox);
        options.add(sensitiveBox);
        options.add(authReplayBox);
        options.add(changeIdsBox);
        options.add(writeReplayBox);
        options.add(insecureTlsBox);
        insecureTlsBox.setToolTipText(Msg.get("crimsonwebsocket.active.insecureTls.tip"));
        changeIdsBox.setToolTipText(Msg.get("crimsonwebsocket.active.changeIds.tip"));
        writeReplayBox.setToolTipText(Msg.get("crimsonwebsocket.active.allowWrites.tip"));

        JPanel sessionPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        sessionPanel.setBorder(
                javax.swing.BorderFactory.createTitledBorder(
                        Msg.get("crimsonwebsocket.active.sessionLife")));
        sessionPanel.add(new JLabel(Msg.get("crimsonwebsocket.active.logoutUrl")));
        logoutUrlField.setColumns(18);
        sessionPanel.add(logoutUrlField);
        sessionPanel.add(new JLabel(Msg.get("crimsonwebsocket.active.logoutMethod")));
        logoutMethodField.setColumns(5);
        sessionPanel.add(logoutMethodField);
        sessionPanel.add(new JLabel(Msg.get("crimsonwebsocket.active.probe")));
        probeField.setColumns(20);
        sessionPanel.add(probeField);
        logoutButton.addActionListener(e -> runLogoutTest());
        sessionPanel.add(logoutButton);

        JPanel destructivePanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        Color danger = javax.swing.UIManager.getColor("Actions.Red");
        if (danger == null) {
            danger = new Color(180, 30, 30);
        }
        destructivePanel.setBorder(
                javax.swing.BorderFactory.createTitledBorder(
                        javax.swing.BorderFactory.createLineBorder(danger),
                        Msg.get("crimsonwebsocket.fuzzer.destructiveArea")));
        destructivePanel.add(new JLabel(Msg.get("crimsonwebsocket.active.destructiveType")));
        destructivePanel.add(destructiveTypeBox);
        destructivePanel.add(new JLabel(Msg.get("crimsonwebsocket.active.destructiveCount")));
        destructiveCountField.setColumns(5);
        destructivePanel.add(destructiveCountField);
        destructivePanel.add(new JLabel(Msg.get("crimsonwebsocket.active.destructiveSize")));
        destructiveSizeField.setColumns(7);
        destructivePanel.add(destructiveSizeField);
        destructivePanel.add(destructiveConsentBox);
        destructiveConsentBox.setToolTipText(Msg.get("crimsonwebsocket.active.destructiveConsent.tip"));
        destructiveButton.addActionListener(e -> runDestructiveTest());
        destructivePanel.add(destructiveButton);

        JPanel north = new JPanel();
        north.setLayout(new BoxLayout(north, BoxLayout.Y_AXIS));
        north.add(fields);
        north.add(options);
        north.add(sessionPanel);
        north.add(destructivePanel);
        JScrollPane northScroll = new JScrollPane(north);
        northScroll.setBorder(null);
        northScroll.setPreferredSize(new java.awt.Dimension(100, 250));

        runButton.addActionListener(e -> runMatrix());
        runButton.setToolTipText(Msg.get("crimsonwebsocket.active.run.tip"));

        HintTable findingsTable = new HintTable(tableModel);
        findingsTable.setEmptyText(Msg.get("crimsonwebsocket.active.emptyFindings"));
        HintTable matrixTable = new HintTable(matrixModel);
        matrixTable.setEmptyText(Msg.get("crimsonwebsocket.active.emptyMatrix"));
        HintTable authTable = new HintTable(authModel);
        authTable.setEmptyText(Msg.get("crimsonwebsocket.active.emptyAuth"));
        resultTabs.addTab(Msg.get("crimsonwebsocket.tab.findings"), new JScrollPane(findingsTable));
        resultTabs.addTab(
                Msg.get("crimsonwebsocket.active.tab.matrix"), new JScrollPane(matrixTable));
        resultTabs.addTab(
                Msg.get("crimsonwebsocket.active.tab.auth"), new JScrollPane(authTable));

        JPanel south = new JPanel(new FlowLayout(FlowLayout.LEFT));
        south.add(runButton);
        south.add(statusLabel);
        add(northScroll, BorderLayout.NORTH);
        add(resultTabs, BorderLayout.CENTER);
        add(south, BorderLayout.SOUTH);
    }

    /**
     * Fills the channel list and selects one channel. The popup menu calls this method.
     *
     * @param selectId channel id to select, or a value below zero to keep the current choice
     */
    public void refreshChannels(int selectId) {
        ChannelItem current = (ChannelItem) channelBox.getSelectedItem();
        int wanted =
                selectId >= 0
                        ? selectId
                        : current != null ? current.id : extension.getSelectedChannelId();
        updatingChannels = true;
        try {
            channelBox.removeAllItems();
            channelBox.addItem(
                    new ChannelItem(-1, Msg.get("crimsonwebsocket.active.channel.none")));
            ChannelItem chosen = null;
            for (WebSocketChannelDTO channel : extension.allChannels()) {
                if (channel.getId() == null) {
                    continue;
                }
                String url = channel.getUrl();
                try {
                    url = HandshakeCapture.toWsUri(url).toString();
                } catch (RuntimeException e) {
                    // Keep the captured URL when it cannot be parsed.
                }
                String status =
                        channel.isConnected()
                                ? " (" + Msg.get("crimsonwebsocket.toolbar.live") + ")"
                                : " (" + Msg.get("crimsonwebsocket.toolbar.closed") + ")";
                ChannelItem item =
                        new ChannelItem(channel.getId(), channel.getId() + " - " + url + status);
                channelBox.addItem(item);
                if (channel.getId() == wanted) {
                    chosen = item;
                }
            }
            if (chosen == null && wanted >= 0) {
                // The channel is not in the list. Add it so the choice is not lost.
                chosen = new ChannelItem(wanted, String.valueOf(wanted));
                channelBox.addItem(chosen);
            }
            if (chosen != null) {
                channelBox.setSelectedItem(chosen);
            }
        } finally {
            updatingChannels = false;
        }
    }

    /** Selects a channel id in this tab. */
    public void selectChannel(int channelId) {
        refreshChannels(channelId);
    }

    private void runMatrix() {
        if (running) {
            return;
        }
        running = true;
        setBusy(true);
        statusLabel.setText(Msg.get("crimsonwebsocket.active.running"));
        tableModel.setRowCount(0);
        matrixModel.setRowCount(0);
        authModel.setRowCount(0);
        ChannelItem selected = (ChannelItem) channelBox.getSelectedItem();
        int channelId = selected == null ? -1 : selected.id;
        String uriText = uriField.getText().trim();
        String originText = originField.getText().trim();
        String credentialHeader = credentialHeaderField.getText().trim();
        String credentialValue = credentialValueField.getText();
        String foreignCredentialValue = foreignCredentialField.getText();
        String roleCredentialsText = roleCredentialsField.getText().trim();
        boolean runCswsh = cswshBox.isSelected();
        boolean runTransport = transportBox.isSelected();
        boolean sensitive = sensitiveBox.isSelected();
        boolean runAuthReplay = authReplayBox.isSelected();
        boolean changeIds = changeIdsBox.isSelected();
        boolean allowWrites = writeReplayBox.isSelected();
        boolean insecure = insecureTlsBox.isSelected();

        new SwingWorker<ScenarioResult, Void>() {
            @Override
            protected ScenarioResult doInBackground() throws Exception {
                // Start from the captured handshake. A filled manual field replaces its value.
                HandshakeContext captured =
                        channelId >= 0
                                ? HandshakeCapture.forChannel(extension, channelId).orElse(null)
                                : null;
                if (channelId >= 0 && captured == null) {
                    throw new IllegalArgumentException(
                            Msg.get("crimsonwebsocket.active.noHandshake", String.valueOf(channelId)));
                }
                HandshakeContext context =
                        HandshakeCapture.merge(
                                captured,
                                uriText.isEmpty() ? null : uriText,
                                originText.isEmpty() ? null : originText,
                                credentialHeader,
                                credentialValue);
                if (context == null) {
                    throw new IllegalArgumentException(Msg.get("crimsonwebsocket.active.noTarget"));
                }
                Profile profile = extension.getActiveProfile();
                if (profile == null) {
                    try {
                        profile = ProfileLoader.fromResource("owasp-default");
                    } catch (IOException e) {
                        throw new IllegalStateException(e);
                    }
                }
                ScenarioOptions.Builder optionBuilder =
                        ScenarioOptions.builder()
                                .runCswsh(runCswsh)
                                .runTransport(runTransport)
                                .sensitiveDataExpected(sensitive)
                                .runAuthReplay(runAuthReplay)
                                .credentialHeader(credentialHeader)
                                .foreignCredentialValue(
                                        foreignCredentialValue.isEmpty()
                                                ? null
                                                : foreignCredentialValue)
                                .changeIds(changeIds)
                                .allowWriteReplay(allowWrites);
                if (!roleCredentialsText.isEmpty()) {
                    optionBuilder.roleCredentialsJson(roleCredentialsText);
                }
                ScenarioOptions options =
                        optionBuilder
                                // Do not replay captured frames to another endpoint.
                                .frames(
                                        channelId < 0
                                                        || captured == null
                                                        || !HandshakeCapture.sameEndpoint(
                                                                captured.getUri(),
                                                                context.getUri())
                                                ? List.of()
                                                : extension
                                                        .getStore()
                                                        .list(
                                                                channelId,
                                                                0L,
                                                                extension
                                                                        .getStore()
                                                                        .getMaxFrames()))
                                .build();
                ActiveWsClient client = new ActiveWsClient(Duration.ofSeconds(10), insecure);
                ScenarioRunner runner = new ScenarioRunner(client, extension.getFindingSink());
                return runner.run(context, channelId, profile, options);
            }

            @Override
            protected void done() {
                running = false;
                setBusy(false);
                try {
                    ScenarioResult result = get();
                    statusLabel.setText(
                            Msg.get(
                                    "crimsonwebsocket.active.done",
                                    String.valueOf(result.getFindings().size())));
                    for (Finding finding : result.getFindings()) {
                        tableModel.addRow(
                                new Object[] {
                                    finding.getCheckId(),
                                    finding.getSeverity().name(),
                                    finding.getTitle(),
                                    finding.getEvidence()
                                });
                    }
                    for (com.crimsonwall.crimsonwebsocket.active.AuthorizationReplayResult row :
                            result.getAuthReplayResults()) {
                        authModel.addRow(
                                new Object[] {
                                    row.getFrameId(),
                                    row.getStatus().name(),
                                    row.getDetail()
                                });
                    }
                    for (com.crimsonwall.crimsonwebsocket.active.HandshakeMatrixRow row :
                            result.getMatrixRows()) {
                        String detail =
                                row.getStatusCode() > 0
                                        ? row.getDetail() + " (HTTP " + row.getStatusCode() + ")"
                                        : row.getDetail();
                        matrixModel.addRow(
                                new Object[] {
                                    Msg.get(
                                            "crimsonwebsocket.active.matrixVariant",
                                            row.getVariant()),
                                    row.getVerdict().name(),
                                    row.getStatusCode() > 0
                                            ? String.valueOf(row.getStatusCode())
                                            : "",
                                    detail
                                });
                    }
                    if (!result.getFindings().isEmpty()) {
                        resultTabs.setSelectedIndex(0);
                    } else if (!result.getMatrixRows().isEmpty()) {
                        resultTabs.setSelectedIndex(1);
                    } else if (!result.getAuthReplayResults().isEmpty()) {
                        resultTabs.setSelectedIndex(2);
                    }
                    if (!result.getWarnings().isEmpty()) {
                        String warnings = String.join(" | ", result.getWarnings());
                        statusLabel.setText(
                                Msg.get(
                                        "crimsonwebsocket.active.doneWarnings",
                                        String.valueOf(result.getFindings().size()),
                                        warnings));
                        statusLabel.setToolTipText(warnings);
                    } else {
                        statusLabel.setToolTipText(null);
                    }
                } catch (Exception e) {
                    JOptionPane.showMessageDialog(
                            ActiveTestsPanel.this,
                            Msg.get("crimsonwebsocket.active.failed", rootMessage(e)),
                            Msg.get("crimsonwebsocket.active.title"),
                            JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private void setBusy(boolean busy) {
        runButton.setEnabled(!busy);
        logoutButton.setEnabled(!busy);
        destructiveButton.setEnabled(!busy);
    }

    private HandshakeContext buildContext(int channelId) {
        HandshakeContext captured =
                channelId >= 0
                        ? HandshakeCapture.forChannel(extension, channelId).orElse(null)
                        : null;
        if (channelId >= 0 && captured == null) {
            throw new IllegalArgumentException(
                    Msg.get("crimsonwebsocket.active.noHandshake", String.valueOf(channelId)));
        }
        String uriText = uriField.getText().trim();
        String originText = originField.getText().trim();
        String credentialHeader = credentialHeaderField.getText().trim();
        String credentialValue = credentialValueField.getText();
        HandshakeContext context =
                HandshakeCapture.merge(
                        captured,
                        uriText.isEmpty() ? null : uriText,
                        originText.isEmpty() ? null : originText,
                        credentialHeader,
                        credentialValue);
        if (context == null) {
            throw new IllegalArgumentException(Msg.get("crimsonwebsocket.active.noTarget"));
        }
        return context;
    }

    private int selectedChannelId() {
        ChannelItem selected = (ChannelItem) channelBox.getSelectedItem();
        return selected == null ? -1 : selected.id;
    }

    private void runLogoutTest() {
        int channelId = selectedChannelId();
        String logoutUrl = logoutUrlField.getText().trim();
        if (logoutUrl.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    Msg.get("crimsonwebsocket.active.logoutUrlNeeded"),
                    Msg.get("crimsonwebsocket.active.title"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        String method = logoutMethodField.getText().trim();
        String probe = probeField.getText();
        boolean insecure = insecureTlsBox.isSelected();
        setBusy(true);
        statusLabel.setText(Msg.get("crimsonwebsocket.active.running"));
        new SwingWorker<Optional<Finding>, Void>() {
            @Override
            protected Optional<Finding> doInBackground() throws Exception {
                HandshakeContext context = buildContext(channelId);
                new SafetyGate().check(context);
                ActiveWsClient client = new ActiveWsClient(Duration.ofSeconds(10), insecure);
                Optional<Finding> finding =
                        new SessionLifeChecker(client, Duration.ofSeconds(5))
                                .check(context, channelId, logoutUrl, method, probe);
                finding.ifPresent(extension.getFindingSink()::add);
                return finding;
            }

            @Override
            protected void done() {
                setBusy(false);
                try {
                    Optional<Finding> finding = get();
                    if (finding.isPresent()) {
                        Finding f = finding.get();
                        tableModel.addRow(
                                new Object[] {
                                    f.getCheckId(),
                                    f.getSeverity().name(),
                                    f.getTitle(),
                                    f.getEvidence()
                                });
                        resultTabs.setSelectedIndex(0);
                        statusLabel.setText(Msg.get("crimsonwebsocket.active.logoutFinding"));
                    } else {
                        statusLabel.setText(Msg.get("crimsonwebsocket.active.logoutClean"));
                    }
                } catch (Exception e) {
                    statusLabel.setText(Msg.get("crimsonwebsocket.active.failed.short"));
                    JOptionPane.showMessageDialog(
                            ActiveTestsPanel.this,
                            Msg.get(
                                    "crimsonwebsocket.active.failed",
                                    rootMessage(e)),
                            Msg.get("crimsonwebsocket.active.title"),
                            JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private void runDestructiveTest() {
        if (!destructiveConsentBox.isSelected()) {
            JOptionPane.showMessageDialog(
                    this,
                    Msg.get("crimsonwebsocket.fuzzer.consent.required"),
                    Msg.get("crimsonwebsocket.active.title"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        int channelId = selectedChannelId();
        String type = String.valueOf(destructiveTypeBox.getSelectedItem());
        int count;
        int size;
        try {
            count = Integer.parseInt(destructiveCountField.getText().trim());
            size = Integer.parseInt(destructiveSizeField.getText().trim());
        } catch (NumberFormatException e) {
            JOptionPane.showMessageDialog(
                    this,
                    Msg.get("crimsonwebsocket.active.destructiveNumber"),
                    Msg.get("crimsonwebsocket.active.title"),
                    JOptionPane.ERROR_MESSAGE);
            return;
        }
        int choice =
                JOptionPane.showConfirmDialog(
                        this,
                        Msg.get(
                                "crimsonwebsocket.active.destructiveConfirm",
                                String.valueOf(channelId),
                                type,
                                String.valueOf(count),
                                String.valueOf(size)),
                        Msg.get("crimsonwebsocket.active.destructiveRun"),
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.WARNING_MESSAGE);
        if (choice != JOptionPane.YES_OPTION) {
            return;
        }
        boolean insecure = insecureTlsBox.isSelected();
        setBusy(true);
        statusLabel.setText(Msg.get("crimsonwebsocket.active.running"));
        new SwingWorker<DestructiveTestResult, Void>() {
            @Override
            protected DestructiveTestResult doInBackground() throws Exception {
                HandshakeContext context = buildContext(channelId);
                new SafetyGate().check(context);
                ActiveWsClient client = new ActiveWsClient(Duration.ofSeconds(10), insecure);
                ConsentGate gate = new ConsentGate(true);
                if ("flood".equalsIgnoreCase(type)) {
                    return DestructiveTests.frameFlood(client, context, count, gate);
                }
                if ("oversized".equalsIgnoreCase(type)) {
                    return DestructiveTests.oversizedFrame(client, context, size, gate);
                }
                return DestructiveTests.socketExhaustion(client, context, count, gate);
            }

            @Override
            protected void done() {
                setBusy(false);
                try {
                    DestructiveTestResult result = get();
                    tableModel.addRow(
                            new Object[] {
                                result.getTestName(),
                                "INFO",
                                result.getNote(),
                                result.getElapsedMs() + " ms"
                            });
                    statusLabel.setText(Msg.get("crimsonwebsocket.active.destructiveDone"));
                } catch (Exception e) {
                    statusLabel.setText(Msg.get("crimsonwebsocket.active.failed.short"));
                    JOptionPane.showMessageDialog(
                            ActiveTestsPanel.this,
                            Msg.get("crimsonwebsocket.active.failed", rootMessage(e)),
                            Msg.get("crimsonwebsocket.active.title"),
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
