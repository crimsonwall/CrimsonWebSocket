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
package com.crimsonwall.crimsonwebsocket.ui;

import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import com.crimsonwall.crimsonwebsocket.active.HandshakeCapture;
import com.crimsonwall.crimsonwebsocket.active.SafetyGate;
import com.crimsonwall.crimsonwebsocket.core.FeatureTabHost;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import com.crimsonwall.crimsonwebsocket.profile.ProfileLoader;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioResult;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.EventQueue;
import java.awt.FlowLayout;
import java.net.URL;
import java.util.List;
import javax.swing.Icon;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.SwingWorker;
import org.parosproxy.paros.control.Control;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;
import org.zaproxy.zap.utils.DisplayUtils;

/**
 * The main status panel. It holds a shared channel/profile toolbar and one tab per feature.
 */
@SuppressWarnings("serial")
public class CrimsonWebSocketPanel extends org.parosproxy.paros.extension.AbstractPanel
        implements FeatureTabHost {

    private static final long serialVersionUID = 1L;

    private static ImageIcon cachedIcon;

    private final JTabbedPane tabs = new JTabbedPane();
    private final transient ExtensionCrimsonWebSocket extension;
    private final JComboBox<ChannelItem> channelBox = new JComboBox<>();
    private final JComboBox<String> profileBox = new JComboBox<>();
    private final JLabel safetyLabel = new JLabel(" ");
    private final JLabel scanStatus = new JLabel(" ");
    private final JButton scanButton = new JButton(Msg.get("crimsonwebsocket.toolbar.scan"));
    private final JCheckBox scanInsecureTls =
            new JCheckBox(Msg.get("crimsonwebsocket.toolbar.scanInsecure"), false);
    private boolean updatingProfile;
    private boolean updatingChannels;
    private boolean restoringState;
    private String lastChannelSnapshot = "";
    private final javax.swing.Timer channelTimer;

    private static final class ChannelItem {
        final int id;
        final String url;
        final boolean connected;
        final String text;

        ChannelItem(int id, String url, boolean connected, String text) {
            this.id = id;
            this.url = url;
            this.connected = connected;
            this.text = text;
        }

        @Override
        public String toString() {
            return text;
        }
    }

    /** Creates the panel shell without an extension source. */
    public CrimsonWebSocketPanel() {
        this(null);
    }

    /**
     * Creates the panel shell with the shared toolbar.
     *
     * @param extension owner extension, or null for a bare shell
     */
    public CrimsonWebSocketPanel(ExtensionCrimsonWebSocket extension) {
        super();
        this.extension = extension;
        setName("Crimson WebSocket");
        setIcon(icon());
        setLayout(new BorderLayout());
        add(buildToolbar(), BorderLayout.NORTH);
        add(tabs, BorderLayout.CENTER);
        tabs.addChangeListener(
                e -> {
                    if (!restoringState) {
                        UiPreferences.setTabIndex(tabs.getSelectedIndex());
                    }
                });
        channelTimer = new javax.swing.Timer(3000, e -> refreshChannels());
        if (extension != null) {
            refreshChannels();
            refreshProfiles();
            extension.addProfileListener(
                    () -> EventQueue.invokeLater(this::refreshProfiles));
            channelTimer.start();
        }
    }

    private JPanel buildToolbar() {
        JPanel bar = new JPanel(new BorderLayout());
        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 2));
        left.add(new JLabel(Msg.get("crimsonwebsocket.toolbar.channel")));
        channelBox.setToolTipText(Msg.get("crimsonwebsocket.toolbar.channel.tip"));
        channelBox.setPrototypeDisplayValue(
                new ChannelItem(-1, "", false, "0000 - wss://crimsonwall.com/ws (live)"));
        channelBox.addActionListener(
                e -> {
                    updateSafety();
                    if (!updatingChannels && extension != null) {
                        ChannelItem selected = (ChannelItem) channelBox.getSelectedItem();
                        if (selected != null) {
                            extension.setSelectedChannelId(selected.id);
                        }
                    }
                });
        left.add(channelBox);
        JButton refresh = new JButton(Msg.get("crimsonwebsocket.toolbar.refresh"));
        refresh.setToolTipText(Msg.get("crimsonwebsocket.toolbar.refresh.tip"));
        refresh.addActionListener(
                e -> {
                    if (extension != null) {
                        extension.refreshChannelLists();
                    }
                    refreshProfiles();
                });
        left.add(refresh);
        left.add(new JLabel(Msg.get("crimsonwebsocket.toolbar.profile")));
        profileBox.setToolTipText(Msg.get("crimsonwebsocket.toolbar.profile.tip"));
        profileBox.addActionListener(e -> loadSelectedProfile());
        left.add(profileBox);
        scanButton.addActionListener(e -> scanSelectedChannel());
        scanButton.setToolTipText(Msg.get("crimsonwebsocket.toolbar.scan.tip"));
        left.add(scanButton);
        scanInsecureTls.setToolTipText(Msg.get("crimsonwebsocket.active.insecureTls.tip"));
        left.add(scanInsecureTls);
        right.add(scanStatus);
        right.add(safetyLabel);
        bar.add(left, BorderLayout.CENTER);
        bar.add(right, BorderLayout.EAST);
        return bar;
    }

    /** Reloads the shared channel selector. */
    public void refreshChannels() {
        if (extension == null) {
            return;
        }
        List<WebSocketChannelDTO> channels = extension.allChannels();
        StringBuilder snapshot = new StringBuilder();
        for (WebSocketChannelDTO channel : channels) {
            snapshot.append(channel.getId())
                    .append(':')
                    .append(channel.getUrl())
                    .append(':')
                    .append(channel.isConnected())
                    .append(';');
        }
        String snapshotText = snapshot.toString();
        if (snapshotText.equals(lastChannelSnapshot) && channelBox.getItemCount() > 0) {
            updateSafety();
            return;
        }
        lastChannelSnapshot = snapshotText;
        ChannelItem current = (ChannelItem) channelBox.getSelectedItem();
        int wanted =
                current == null || current.id < 0
                        ? extension.getSelectedChannelId()
                        : current.id;
        updatingChannels = true;
        try {
            channelBox.removeAllItems();
            channelBox.addItem(
                    new ChannelItem(
                            -1, null, false, Msg.get("crimsonwebsocket.active.channel.none")));
            ChannelItem chosen = null;
            for (WebSocketChannelDTO channel : channels) {
                if (channel.getId() == null) {
                    continue;
                }
                String url = channel.getUrl();
                try {
                    url = HandshakeCapture.toWsUri(url).toString();
                } catch (RuntimeException ignored) {
                    // Keep the captured URL.
                }
                boolean live = channel.isConnected();
                String text =
                        channel.getId()
                                + " - "
                                + url
                                + (live
                                        ? " (" + Msg.get("crimsonwebsocket.toolbar.live") + ")"
                                        : " (" + Msg.get("crimsonwebsocket.toolbar.closed") + ")");
                ChannelItem item = new ChannelItem(channel.getId(), url, live, text);
                channelBox.addItem(item);
                if (channel.getId() == wanted) {
                    chosen = item;
                }
            }
            if (chosen != null) {
                channelBox.setSelectedItem(chosen);
            }
        } finally {
            updatingChannels = false;
        }
        updateSafety();
        if (wanted >= 0) {
            extension.setSelectedChannelId(wanted);
        }
    }

    /** Selects a channel id in the shared channel selector without changing the selection. */
    public void selectChannel(int channelId) {
        if (channelBox == null) {
            return;
        }
        updatingChannels = true;
        try {
            for (int i = 0; i < channelBox.getItemCount(); i++) {
                ChannelItem item = channelBox.getItemAt(i);
                if (item != null && item.id == channelId) {
                    channelBox.setSelectedIndex(i);
                    break;
                }
            }
        } finally {
            updatingChannels = false;
        }
        updateSafety();
    }

    /** Reloads the profile selector. */
    public void refreshProfiles() {
        if (extension == null) {
            return;
        }
        Profile active = extension.getActiveProfile();
        String current = active == null ? null : active.getName();
        updatingProfile = true;
        try {
            profileBox.removeAllItems();
            for (String name : ProfileLoader.listAvailable()) {
                profileBox.addItem(name);
            }
            if (current != null) {
                profileBox.setSelectedItem(current);
                UiPreferences.setProfile(current);
            }
            if (active != null) {
                profileBox.setToolTipText(
                        Msg.get(
                                "crimsonwebsocket.toolbar.profile.info",
                                active.getName(),
                                String.valueOf(active.getChecks().size()),
                                String.valueOf(active.getPayloadSets().size())));
            }
        } finally {
            updatingProfile = false;
        }
    }

    private void loadSelectedProfile() {
        if (updatingProfile || extension == null || profileBox.getSelectedItem() == null) {
            return;
        }
        String name = String.valueOf(profileBox.getSelectedItem());
        Profile active = extension.getActiveProfile();
        if (active != null && name.equals(active.getName())) {
            return;
        }
        var analysis = extension.getAnalysisFeature();
        if (analysis == null) {
            return;
        }
        try {
            try {
                analysis.loadProfileFile(name + ".json");
            } catch (java.io.IOException missing) {
                analysis.loadProfileResource(name);
            }
            scanStatus.setText(Msg.get("crimsonwebsocket.toolbar.profileLoaded", name));
            UiPreferences.setProfile(name);
        } catch (Exception e) {
            JOptionPane.showMessageDialog(
                    this,
                    e.getMessage(),
                    Msg.get("crimsonwebsocket.checks.profileInvalid"),
                    JOptionPane.ERROR_MESSAGE);
            refreshProfiles();
        }
    }

    /** Restores the last selected channel, profile and tab. */
    public void restoreState() {
        if (extension == null) {
            return;
        }
        restoringState = true;
        try {
            String savedProfile = UiPreferences.getProfile();
            var analysis = extension.getAnalysisFeature();
            if (analysis != null
                    && !savedProfile.isBlank()
                    && (extension.getActiveProfile() == null
                            || !savedProfile.equals(extension.getActiveProfile().getName()))) {
                try {
                    try {
                        analysis.loadProfileFile(savedProfile + ".json");
                    } catch (java.io.IOException missing) {
                        analysis.loadProfileResource(savedProfile);
                    }
                } catch (Exception ignored) {
                    // Keep the current profile when the saved one is gone.
                }
                refreshProfiles();
            }
            int savedChannel = UiPreferences.getSelectedChannel();
            if (savedChannel >= 0) {
                extension.setSelectedChannelId(savedChannel);
                selectChannel(savedChannel);
            }
            int savedTab = UiPreferences.getTabIndex();
            if (savedTab >= 0 && savedTab < tabs.getTabCount()) {
                tabs.setSelectedIndex(savedTab);
            }
        } finally {
            restoringState = false;
        }
    }

    /** Stops the background channel refresh timer. */
    public void stop() {
        channelTimer.stop();
    }

    /** Refreshes the ZAP mode/scope safety label. */
    public void refreshSafety() {
        updateSafety();
    }

    private void updateSafety() {
        if (safetyLabel == null) {
            return;
        }
        ChannelItem selected = (ChannelItem) channelBox.getSelectedItem();
        String mode = "standard";
        try {
            Control control = Control.getSingleton();
            if (control != null && control.getMode() != null) {
                mode = control.getMode().name();
            }
        } catch (Throwable ignored) {
            // Headless tests do not initialize Control.
        }
        String reason =
                selected == null || selected.url == null
                        ? ""
                        : new SafetyGate().blockReason(selected.url);
        safetyLabel.setText(
                reason.isBlank()
                        ? Msg.get("crimsonwebsocket.toolbar.safetyOk", mode)
                        : Msg.get("crimsonwebsocket.toolbar.safetyBlocked", mode, reason));
    }

    private void scanSelectedChannel() {
        if (extension == null) {
            return;
        }
        ChannelItem selected = (ChannelItem) channelBox.getSelectedItem();
        if (selected == null || selected.id < 0) {
            JOptionPane.showMessageDialog(
                    this,
                    Msg.get("crimsonwebsocket.active.noTarget"),
                    Msg.get("crimsonwebsocket.toolbar.scan"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if (!new SafetyGate().isAllowed(selected.url)) {
            updateSafety();
            JOptionPane.showMessageDialog(
                    this,
                    safetyLabel.getText(),
                    Msg.get("crimsonwebsocket.toolbar.scan"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        int channelId = selected.id;
        boolean insecure = scanInsecureTls.isSelected();
        scanButton.setEnabled(false);
        scanStatus.setText(Msg.get("crimsonwebsocket.toolbar.scanning"));
        new SwingWorker<ScenarioResult, Void>() {
            @Override
            protected ScenarioResult doInBackground() {
                return extension.scanChannel(channelId, insecure);
            }

            @Override
            protected void done() {
                scanButton.setEnabled(true);
                try {
                    ScenarioResult result = get();
                    String text =
                            Msg.get(
                                    "crimsonwebsocket.toolbar.scanDone",
                                    String.valueOf(result.getFindings().size()));
                    if (!result.getWarnings().isEmpty()) {
                        text =
                                text
                                        + " / "
                                        + Msg.get(
                                                "crimsonwebsocket.toolbar.scanWarnings",
                                                String.valueOf(result.getWarnings().size()));
                    }
                    scanStatus.setText(text);
                } catch (Exception e) {
                    Throwable root = e;
                    while (root.getCause() != null) {
                        root = root.getCause();
                    }
                    scanStatus.setText(Msg.get("crimsonwebsocket.toolbar.scanFailed"));
                    JOptionPane.showMessageDialog(
                            CrimsonWebSocketPanel.this,
                            root.getMessage() == null ? root.toString() : root.getMessage(),
                            Msg.get("crimsonwebsocket.toolbar.scan"),
                            JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    /** Loads the add-on icon once. Returns null when the resource is missing. */
    private static ImageIcon icon() {
        if (cachedIcon == null) {
            URL resource =
                    CrimsonWebSocketPanel.class.getResource(
                            "/com/crimsonwall/crimsonwebsocket/resources/crimsonwebsocket-icon.png");
            if (resource != null) {
                cachedIcon = new ImageIcon(DisplayUtils.getScaledIcon(resource).getImage());
            }
        }
        return cachedIcon;
    }

    /**
     * Selects a tab and brings the panel to the front.
     *
     * @param body the tab body that was added with {@link #addFeatureTab}
     */
    public void selectFeatureTab(Component body) {
        try {
            tabs.setSelectedComponent(body);
        } catch (IllegalArgumentException e) {
            // The body is not a tab. No action.
            return;
        }
        setTabFocus();
    }

    @Override
    public void addFeatureTab(String title, Icon icon, Component body) {
        if (EventQueue.isDispatchThread()) {
            tabs.addTab(title, icon, body);
        } else {
            EventQueue.invokeLater(() -> tabs.addTab(title, icon, body));
        }
    }
}
