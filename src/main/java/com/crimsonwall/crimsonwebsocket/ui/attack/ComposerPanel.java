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
import com.crimsonwall.crimsonwebsocket.active.ActiveSession;
import com.crimsonwall.crimsonwebsocket.active.ActiveWsClient;
import com.crimsonwall.crimsonwebsocket.active.HandshakeCapture;
import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import com.crimsonwall.crimsonwebsocket.active.Reply;
import com.crimsonwall.crimsonwebsocket.active.SafetyGate;
import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.protocol.DecodedMessage;
import com.crimsonwall.crimsonwebsocket.protocol.ProtocolDecoder;
import com.crimsonwall.crimsonwebsocket.protocol.ProtocolDecoders;
import com.crimsonwall.crimsonwebsocket.ui.Msg;
import com.crimsonwall.crimsonwebsocket.ui.analyze.HexDump;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import javax.swing.AbstractAction;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.SwingWorker;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;

/**
 * Composer tab. Crafts and sends one frame, text or binary, by proxy inject or replay, or on a
 * fresh temporary session with a reply pane.
 */
@SuppressWarnings("serial")
public final class ComposerPanel extends JPanel {

    private final ExtensionCrimsonWebSocket extension;
    private final JComboBox<String> channelBox = new JComboBox<>();
    private final JTextField channelField = new JTextField("0");
    private final JComboBox<String> directionBox = new JComboBox<>(new String[] {"c2s", "s2c"});
    private final JComboBox<String> opcodeBox =
            new JComboBox<>(
                    new String[] {
                        Msg.get("crimsonwebsocket.composer.opcode.text"),
                        Msg.get("crimsonwebsocket.composer.opcode.binary")
                    });
    private final JComboBox<String> encodingBox =
            new JComboBox<>(new String[] {"text", "hex", "base64"});
    private final JTextArea payloadArea = new JTextArea(6, 40);
    private final JTextArea replyArea = new JTextArea(6, 40);
    private final JTextField replayIdField = new JTextField("0");
    private final JCheckBox newSessionBox =
            new JCheckBox(Msg.get("crimsonwebsocket.composer.newSession"), false);
    private final JCheckBox insecureTlsBox =
            new JCheckBox(Msg.get("crimsonwebsocket.active.insecureTls"), false);
    private final JButton sendButton = new JButton(Msg.get("crimsonwebsocket.composer.send"));
    private final JButton replayButton = new JButton(Msg.get("crimsonwebsocket.composer.replay"));
    private final JLabel statusLabel = new JLabel(" ");
    private boolean updatingChannels;

    /**
     * Creates the composer tab.
     *
     * @param extension owner extension, used to send the frame
     */
    public ComposerPanel(ExtensionCrimsonWebSocket extension) {
        super(new BorderLayout());
        this.extension = extension;
        payloadArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        replyArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        replyArea.setEditable(false);
        insecureTlsBox.setToolTipText(Msg.get("crimsonwebsocket.active.insecureTls.tip"));

        JPanel form = new JPanel(new GridLayout(0, 2, 4, 4));
        JPanel channelRow = new JPanel(new BorderLayout(4, 0));
        channelRow.add(channelBox, BorderLayout.CENTER);
        JButton refresh = new JButton(Msg.get("crimsonwebsocket.active.channel.refresh"));
        refresh.addActionListener(e -> refreshChannels(-1));
        channelRow.add(refresh, BorderLayout.EAST);
        form.add(new JLabel(Msg.get("crimsonwebsocket.composer.channel")));
        form.add(channelRow);
        form.add(new JLabel(Msg.get("crimsonwebsocket.composer.channelId")));
        form.add(channelField);
        form.add(new JLabel(Msg.get("crimsonwebsocket.composer.direction")));
        form.add(directionBox);
        form.add(new JLabel(Msg.get("crimsonwebsocket.composer.opcode")));
        form.add(opcodeBox);
        form.add(new JLabel(Msg.get("crimsonwebsocket.composer.encoding")));
        form.add(encodingBox);
        form.add(newSessionBox);
        form.add(insecureTlsBox);
        refreshChannels(-1);

        channelBox.addActionListener(
                e -> {
                    if (updatingChannels) {
                        return;
                    }
                    Object selected = channelBox.getSelectedItem();
                    if (selected != null) {
                        String text = String.valueOf(selected);
                        int dash = text.indexOf(" - ");
                        if (dash > 0) {
                            String idText = text.substring(0, dash).trim();
                            channelField.setText(idText);
                            try {
                                extension.setSelectedChannelId(Integer.parseInt(idText));
                            } catch (NumberFormatException ignored) {
                                // Manual channel text.
                            }
                        }
                    }
                });
        opcodeBox.addActionListener(
                e -> encodingBox.setEnabled(opcodeBox.getSelectedIndex() == 1));
        encodingBox.setEnabled(false);
        newSessionBox.setToolTipText(Msg.get("crimsonwebsocket.composer.newSession.tip"));
        encodingBox.setToolTipText(Msg.get("crimsonwebsocket.composer.encoding.tip"));

        JButton prettyButton = new JButton(Msg.get("crimsonwebsocket.composer.pretty"));
        prettyButton.addActionListener(e -> prettyPrint());
        sendButton.addActionListener(e -> send());
        sendButton.setToolTipText(Msg.get("crimsonwebsocket.composer.send.tip"));
        replayButton.addActionListener(e -> replay());
        payloadArea
                .getInputMap(JComponent.WHEN_FOCUSED)
                .put(KeyStroke.getKeyStroke("control ENTER"), "send");
        payloadArea
                .getActionMap()
                .put(
                        "send",
                        new AbstractAction() {
                            @Override
                            public void actionPerformed(java.awt.event.ActionEvent e) {
                                send();
                            }
                        });

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT));
        buttons.add(sendButton);
        buttons.add(prettyButton);
        buttons.add(new JLabel(Msg.get("crimsonwebsocket.composer.replayId")));
        buttons.add(replayIdField);
        buttons.add(replayButton);
        buttons.add(statusLabel);

        JSplitPane split =
                new JSplitPane(
                        JSplitPane.VERTICAL_SPLIT,
                        titled(new JScrollPane(payloadArea), Msg.get("crimsonwebsocket.composer.request")),
                        titled(new JScrollPane(replyArea), Msg.get("crimsonwebsocket.composer.reply")));
        split.setResizeWeight(0.55);

        add(form, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
        add(buttons, BorderLayout.SOUTH);
    }

    private static JScrollPane titled(JScrollPane pane, String title) {
        pane.setBorder(javax.swing.BorderFactory.createTitledBorder(title));
        return pane;
    }

    /** Reloads the channel selector. */
    public void refreshChannels(int selectId) {
        updatingChannels = true;
        try {
            channelBox.removeAllItems();
            channelBox.addItem(Msg.get("crimsonwebsocket.active.channel.none"));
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
                channelBox.addItem(channel.getId() + " - " + url);
                if (channel.getId() == selectId) {
                    channelBox.setSelectedIndex(channelBox.getItemCount() - 1);
                }
            }
        } finally {
            updatingChannels = false;
        }
    }

    /** Selects a channel id in the channel selector. */
    public void selectChannel(int channelId) {
        refreshChannels(channelId);
        if (channelId >= 0) {
            channelField.setText(String.valueOf(channelId));
        }
    }

    /**
     * Fills the form from a captured frame. The popup menu calls this method.
     *
     * @param channelId channel id
     * @param direction {@code c2s} or {@code s2c}, or null to keep the current value
     * @param payload frame payload to send
     */
    public void prefill(int channelId, String direction, String payload) {
        prefill(channelId, direction, payload, 1);
    }

    /**
     * Fills the form from a captured frame, including its opcode.
     *
     * @param channelId channel id
     * @param direction direction or null
     * @param payload payload
     * @param opcode frame opcode
     */
    public void prefill(int channelId, String direction, String payload, int opcode) {
        channelField.setText(String.valueOf(channelId));
        refreshChannels(channelId);
        if (direction != null) {
            directionBox.setSelectedItem(direction);
        }
        opcodeBox.setSelectedIndex(opcode == 2 ? 1 : 0);
        if (opcode == 2) {
            encodingBox.setSelectedItem("base64");
        } else {
            encodingBox.setSelectedItem("text");
        }
        payloadArea.setText(payload == null ? "" : payload);
        replyArea.setText("");
        statusLabel.setText(" ");
    }

    private void prettyPrint() {
        String text = payloadArea.getText();
        if (text == null || text.isBlank()) {
            return;
        }
        try {
            payloadArea.setText(JsonText.pretty(text));
            statusLabel.setText(Msg.get("crimsonwebsocket.composer.prettyDone"));
            return;
        } catch (RuntimeException ignored) {
            // Try a framed protocol decoder.
        }
        ProtocolDecoder decoder = ProtocolDecoders.find(text);
        if (decoder != null) {
            try {
                DecodedMessage decoded = decoder.decode(text);
                String body = decoded == null ? null : decoded.getJsonBody();
                if (body != null) {
                    String pretty = JsonText.pretty(body.trim());
                    payloadArea.setText(decoder.encode(text, pretty));
                    statusLabel.setText(Msg.get("crimsonwebsocket.composer.prettyDone"));
                    return;
                }
            } catch (RuntimeException ignored) {
                // Fall through.
            }
        }
        statusLabel.setText(Msg.get("crimsonwebsocket.composer.prettyFailed"));
    }

    private void send() {
        if (!sendButton.isEnabled()) {
            return;
        }
        int channelId;
        try {
            channelId = Integer.parseInt(channelField.getText().trim());
        } catch (NumberFormatException e) {
            showMessage(Msg.get("crimsonwebsocket.composer.channelNumber"));
            return;
        }
        String direction = (String) directionBox.getSelectedItem();
        int opcode = opcodeBox.getSelectedIndex() == 1 ? 2 : 1;
        byte[] payload;
        try {
            payload = encodePayload(payloadArea.getText(), opcode, encodingBox.getSelectedItem());
        } catch (IllegalArgumentException e) {
            showMessage(Msg.get("crimsonwebsocket.composer.badPayload", e.getMessage()));
            return;
        }
        boolean fresh = newSessionBox.isSelected();
        boolean insecure = insecureTlsBox.isSelected();
        sendButton.setEnabled(false);
        statusLabel.setText(Msg.get("crimsonwebsocket.composer.sending"));
        new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() throws Exception {
                if (fresh && channelId >= 0) {
                    HandshakeContext baseline =
                            HandshakeCapture.forChannel(extension, channelId)
                                    .orElseThrow(
                                            () ->
                                                    new IllegalArgumentException(
                                                            Msg.get(
                                                            "crimsonwebsocket.active.noHandshake",
                                                            String.valueOf(channelId))));
                    try (ActiveSession session = openFresh(new SafetyGate(), baseline, insecure)) {
                        Reply reply =
                                opcode == 2
                                        ? session.sendBinaryAndWait(
                                                payload, Duration.ofSeconds(5))
                                        : session.sendTextAndWait(
                                                new String(payload, StandardCharsets.UTF_8),
                                                Duration.ofSeconds(5));
                        return formatReply(reply);
                    }
                }
                long since = extension.getStore().getNewestId();
                boolean sent = extension.injectBytes(channelId, direction, opcode, payload);
                if (!sent) {
                    return Msg.get(
                            "crimsonwebsocket.composer.notInjectable",
                            String.valueOf(channelId));
                }
                long deadline = System.currentTimeMillis() + 2500;
                while (System.currentTimeMillis() < deadline) {
                    for (FrameRecord candidate :
                            extension.getStore().list(channelId, since, 100)) {
                        if ("s2c".equals(candidate.getDirection())) {
                            String text = candidate.getPayload();
                            if (text == null && candidate.getRawPayload() != null) {
                                text = HexDump.of(candidate.getRawPayload());
                            }
                            if (text != null && !text.isBlank()) {
                                return text;
                            }
                        }
                    }
                    try {
                        Thread.sleep(75L);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
                return Msg.get("crimsonwebsocket.composer.sentProxy");
            }

            @Override
            protected void done() {
                sendButton.setEnabled(true);
                try {
                    String result = get();
                    appendReply(result);
                    statusLabel.setText(Msg.get("crimsonwebsocket.composer.sent"));
                } catch (Exception e) {
                    statusLabel.setText(Msg.get("crimsonwebsocket.composer.failed"));
                    showMessage(
                            Msg.get(
                                    "crimsonwebsocket.composer.sendFailed",
                                    rootMessage(e)));
                }
            }
        }.execute();
    }

    /**
     * Opens a new session after the safety check. Safe mode and scope apply here.
     *
     * @param gate mode and scope check
     * @param baseline captured handshake
     * @param insecure true to accept any server certificate
     * @return the open session
     * @throws IOException when the connection fails
     */
    static ActiveSession openFresh(SafetyGate gate, HandshakeContext baseline, boolean insecure)
            throws IOException {
        gate.check(baseline);
        return new ActiveWsClient(Duration.ofSeconds(10), insecure).connect(baseline);
    }

    private void appendReply(String text) {
        if (replyArea.getText().length() > 0) {
            replyArea.append("\n");
        }
        replyArea.append(text);
        replyArea.setCaretPosition(replyArea.getDocument().getLength());
    }

    private static String formatReply(Reply reply) {
        if (reply.isClosed()) {
            return Msg.get(
                    "crimsonwebsocket.composer.replyClosed",
                    String.valueOf(reply.getCloseCode()));
        }
        if (reply.isTimedOut()) {
            return Msg.get("crimsonwebsocket.composer.replyTimeout");
        }
        if (reply.getText() != null) {
            return reply.getText();
        }
        if (reply.getData() != null) {
            return HexDump.of(reply.getData());
        }
        return "";
    }

    /** Converts the editor text to bytes with the selected encoding. */
    static byte[] encodePayload(String text, int opcode, Object encoding) {
        String value = text == null ? "" : text;
        if (opcode != 2 || encoding == null || "text".equals(encoding)) {
            return value.getBytes(StandardCharsets.UTF_8);
        }
        if ("base64".equals(encoding)) {
            try {
                return Base64.getDecoder().decode(value.trim());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("base64 text is not valid");
            }
        }
        String hex = value.replaceAll("\\s+", "");
        if (hex.length() % 2 != 0) {
            throw new IllegalArgumentException("hex text needs an even number of digits");
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            try {
                out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("hex text has a bad digit");
            }
        }
        return out;
    }

    private void replay() {
        if (!replayButton.isEnabled()) {
            return;
        }
        long id;
        try {
            id = Long.parseLong(replayIdField.getText().trim());
        } catch (NumberFormatException e) {
            showMessage(Msg.get("crimsonwebsocket.composer.frameNumber"));
            return;
        }
        replayButton.setEnabled(false);
        statusLabel.setText(Msg.get("crimsonwebsocket.composer.sending"));
        boolean fresh = newSessionBox.isSelected();
        boolean insecure = insecureTlsBox.isSelected();
        new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() throws Exception {
                if (fresh) {
                    FrameRecord record = extension.getStore().get(id);
                    if (record == null) {
                        return Msg.get(
                                "crimsonwebsocket.composer.noFrame", String.valueOf(id));
                    }
                    HandshakeContext baseline =
                            HandshakeCapture.forChannel(extension, record.getChannelId())
                                    .orElseThrow(
                                            () ->
                                                    new IllegalArgumentException(
                                                            Msg.get(
                                                            "crimsonwebsocket.active.noHandshake",
                                                            String.valueOf(
                                                                    record.getChannelId()))));
                    try (ActiveSession session = openFresh(new SafetyGate(), baseline, insecure)) {
                        String payload =
                                record.getForwarded() != null
                                        ? record.getForwarded()
                                        : record.getPayload();
                        if (payload != null) {
                            Reply reply =
                                    session.sendTextAndWait(payload, Duration.ofSeconds(5));
                            return formatReply(reply);
                        }
                        byte[] raw = record.getRawPayload();
                        if (raw != null) {
                            Reply reply =
                                    session.sendBinaryAndWait(raw, Duration.ofSeconds(5));
                            return formatReply(reply);
                        }
                        return Msg.get(
                                "crimsonwebsocket.composer.noFrame", String.valueOf(id));
                    }
                }
                return extension.replay(id, "")
                        ? Msg.get("crimsonwebsocket.composer.replayed", String.valueOf(id))
                        : Msg.get("crimsonwebsocket.composer.noFrame", String.valueOf(id));
            }

            @Override
            protected void done() {
                replayButton.setEnabled(true);
                try {
                    String result = get();
                    if (result.equals(
                            Msg.get(
                                    "crimsonwebsocket.composer.noFrame",
                                    String.valueOf(id)))) {
                        statusLabel.setText(Msg.get("crimsonwebsocket.composer.failed"));
                        showMessage(result);
                    } else {
                        statusLabel.setText(Msg.get("crimsonwebsocket.composer.sent"));
                        appendReply(result);
                    }
                } catch (Exception e) {
                    statusLabel.setText(Msg.get("crimsonwebsocket.composer.failed"));
                    showMessage(
                            Msg.get(
                                    "crimsonwebsocket.composer.replayFailed",
                                    rootMessage(e)));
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

    private void showMessage(String text) {
        JOptionPane.showMessageDialog(
                this,
                text,
                Msg.get("crimsonwebsocket.composer.title"),
                JOptionPane.INFORMATION_MESSAGE);
    }
}
