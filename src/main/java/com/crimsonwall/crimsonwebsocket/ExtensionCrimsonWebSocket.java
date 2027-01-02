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
package com.crimsonwall.crimsonwebsocket;

import com.crimsonwall.crimsonwebsocket.active.ActiveApiModule;
import com.crimsonwall.crimsonwebsocket.analyze.AnalysisFeature;
import com.crimsonwall.crimsonwebsocket.analyze.ZapPassiveScannerBridge;
import com.crimsonwall.crimsonwebsocket.api.CrimsonWebSocketAPI;
import com.crimsonwall.crimsonwebsocket.capture.DropObserver;
import com.crimsonwall.crimsonwebsocket.capture.FrameCapture;
import com.crimsonwall.crimsonwebsocket.core.FeatureTabHost;
import com.crimsonwall.crimsonwebsocket.core.FindingSink;
import com.crimsonwall.crimsonwebsocket.ui.CrimsonWebSocketPanel;
import com.crimsonwall.crimsonwebsocket.ui.Msg;
import com.crimsonwall.crimsonwebsocket.ui.SendToPopupMenu;
import com.crimsonwall.crimsonwebsocket.ui.attack.ActiveTestsPanel;
import com.crimsonwall.crimsonwebsocket.ui.attack.ComposerPanel;
import com.crimsonwall.crimsonwebsocket.ui.attack.FuzzerPanel;
import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.Session;
import org.zaproxy.zap.extension.websocket.ExtensionWebSocket;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;
import org.zaproxy.zap.extension.websocket.WebSocketProxy;

/**
 * Main extension. Registers a WebSocket sender listener and the API, and owns the frame store,
 * the rule engine and the channel-to-proxy map used for injection.
 */
public class ExtensionCrimsonWebSocket extends ExtensionAdaptor {

    private static final Logger LOGGER = LogManager.getLogger(ExtensionCrimsonWebSocket.class);

    public static final String NAME = "ExtensionCrimsonWebSocket";

    private final FrameStore store = new FrameStore(5000);
    private final RuleEngine rules = new RuleEngine();
    private final Map<Integer, WebSocketProxy> proxies = new ConcurrentHashMap<>();
    // Messages that arrived in more than one frame. Weak keys free closed messages.
    private final java.util.Map<WebSocketMessage, Boolean> fragmented =
            java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());
    // Messages that ZAP or a user injected. Weak keys free closed messages.
    private final java.util.Map<WebSocketMessage, Boolean> injected =
            java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());
    private final com.crimsonwall.crimsonwebsocket.scenario.BackgroundScanManager scans =
            new com.crimsonwall.crimsonwebsocket.scenario.BackgroundScanManager();

    private volatile FrameListener listener;
    private volatile DropObserver dropObserver;
    private volatile ZapPassiveScannerBridge passiveBridge;
    private volatile CrimsonWebSocketAPI api;
    private volatile boolean attached;

    // The main panel, set only when ZAP runs with a view.
    private volatile CrimsonWebSocketPanel panel;

    // The attack tabs. The popup menu fills them. They stay null when ZAP runs without a view.
    private volatile ComposerPanel composerPanel;
    private volatile FuzzerPanel fuzzerPanel;
    private volatile ActiveTestsPanel activePanel;

    // Gets each captured frame. Workstream A uses it to save frames to the session database.
    private volatile Consumer<FrameRecord> frameObserver;

    // The analysis feature (Workstream A). It owns the tables, tabs and checks.
    private volatile AnalysisFeature analysis;

    // The sink for findings. It drops findings until Workstream A installs the real sink.
    private volatile FindingSink findingSink = FindingSink.NO_OP;

    private final List<Runnable> profileListeners = new java.util.concurrent.CopyOnWriteArrayList<>();
    private volatile int selectedChannelId = -1;

    // Guards publishStopped. A replay cannot publish while the unload closes the events.
    private final Object publishLock = new Object();
    // True after the unload. A late replay must not register the publisher again.
    private boolean publishStopped;

    /** Creates the extension. */
    @SuppressWarnings("this-escape")
    public ExtensionCrimsonWebSocket() {
        super(NAME);
        setI18nPrefix("crimsonwebsocket");
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);

        this.listener = new FrameListener(this);
        this.dropObserver = new DropObserver(this);
        RuleStore.loadInto(rules);
        this.api = new CrimsonWebSocketAPI(this);
        extensionHook.addApiImplementor(api);

        // Add the panel shell only when ZAP runs with a view.
        if (hasView()) {
            this.panel = new CrimsonWebSocketPanel(this);
            extensionHook.getHookView().addStatusPanel(panel);
        }

        // Workstream A registration block: analysis tabs and the analysis API module.
        this.analysis = new AnalysisFeature(this);
        this.analysis.register(extensionHook);
        // Workstream B registration block: attack tabs and the active API module.
        api.addModule(new ActiveApiModule(this));
        if (hasView()) {
            this.composerPanel = new ComposerPanel(this);
            this.fuzzerPanel = new FuzzerPanel(this);
            this.activePanel = new ActiveTestsPanel(this);
            getTabHost().addFeatureTab(Msg.get("crimsonwebsocket.tab.composer"), null, composerPanel);
            getTabHost().addFeatureTab(Msg.get("crimsonwebsocket.tab.fuzzer"), null, fuzzerPanel);
            getTabHost().addFeatureTab(Msg.get("crimsonwebsocket.tab.active"), null, activePanel);
        }
        // Popup registration block: send a WebSockets tab message to a CrimsonWebSocket tab.
        if (hasView()) {
            for (SendToPopupMenu.Target target : SendToPopupMenu.Target.values()) {
                extensionHook.getHookMenu().addPopupMenuItem(new SendToPopupMenu(this, target));
            }
        }

        extensionHook.addSessionListener(
                new SessionChangedListener() {
                    @Override
                    public void sessionChanged(Session session) {
                        scans.cancelAll();
                        proxies.clear();
                        store.clear();
                        refreshChannelLists();
                        // Load the frames that the new session holds.
                        AnalysisFeature current = analysis;
                        if (current != null) {
                            current.onSessionChanged();
                        }
                    }

                    @Override
                    public void sessionAboutToChange(Session session) {
                        scans.cancelAll();
                        // Stop runs that the UI and automation started.
                        com.crimsonwall.crimsonwebsocket.scenario.ScanControl.cancelEvery();
                        AnalysisFeature current = analysis;
                        if (current != null) {
                            current.onSessionAboutToChange();
                        }
                        proxies.clear();
                        store.clear();
                    }

                    @Override
                    public void sessionScopeChanged(Session session) {
                        // A target can leave the scope. Stop all runs in Protected mode.
                        if (isProtectedMode()) {
                            stopAllRuns();
                        }
                        CrimsonWebSocketPanel current = panel;
                        if (current != null) {
                            current.refreshSafety();
                        }
                    }

                    @Override
                    public void sessionModeChanged(Control.Mode mode) {
                        // Safe mode refuses all active traffic.
                        if (mode == Control.Mode.safe || mode == Control.Mode.protect) {
                            stopAllRuns();
                        }
                        CrimsonWebSocketPanel current = panel;
                        if (current != null) {
                            current.refreshSafety();
                        }
                    }
                });

        if (panel != null) {
            panel.restoreState();
        }
        attach();
    }

    /** Stops every running scan and fuzz run. */
    private void stopAllRuns() {
        scans.cancelAll();
        com.crimsonwall.crimsonwebsocket.scenario.ScanControl.cancelEvery();
    }

    private static boolean isProtectedMode() {
        Control control = Control.getSingleton();
        return control != null && control.getMode() == Control.Mode.protect;
    }

    @Override
    public void postInit() {
        super.postInit();
        attach();
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        try {
            release();
        } finally {
            // Close the events last. Do this also when an earlier step fails.
            synchronized (publishLock) {
                publishStopped = true;
                CoverageEvents.close();
            }
        }
    }

    /** Stops the work of the add-on and frees its resources. */
    private void release() {
        detach();
        proxies.clear();
        store.clear();
        rules.clear();
        AnalysisFeature currentAnalysis = analysis;
        if (currentAnalysis != null) {
            currentAnalysis.unload();
        }
        analysis = null;
        CrimsonWebSocketPanel currentPanel = panel;
        if (currentPanel != null) {
            currentPanel.stop();
        }
        frameObserver = null;
        api = null;
        listener = null;
        dropObserver = null;
        panel = null;
        composerPanel = null;
        fuzzerPanel = null;
        activePanel = null;
        findingSink = FindingSink.NO_OP;
        scans.close();
        profileListeners.clear();
        super.unload();
    }

    private static ExtensionWebSocket websocketExtension() {
        return Control.getSingleton()
                .getExtensionLoader()
                .getExtension(ExtensionWebSocket.class);
    }

    private synchronized void attach() {
        if (listener == null) {
            return;
        }
        ExtensionWebSocket websocket = websocketExtension();
        if (websocket == null) {
            if (!attached) {
                LOGGER.warn("WebSockets add-on is not loaded; capture is not attached");
            }
            return;
        }
        if (!attached) {
            websocket.addAllChannelSenderListener(listener);
            if (dropObserver != null) {
                websocket.addAllChannelObserver(dropObserver);
            }
            attached = true;
            LOGGER.info("Crimson WebSocket attached to the WebSockets add-on");
        }
        AnalysisFeature currentAnalysis = analysis;
        if (passiveBridge == null && currentAnalysis != null) {
            passiveBridge =
                    ZapPassiveScannerBridge.register(websocket, currentAnalysis);
        }
    }

    private synchronized void detach() {
        if (passiveBridge != null) {
            passiveBridge.unregister();
            passiveBridge = null;
        }
        if (!attached || listener == null) {
            return;
        }
        ExtensionWebSocket websocket = websocketExtension();
        if (websocket != null) {
            websocket.removeAllChannelSenderListener(listener);
            if (dropObserver != null) {
                websocket.removeAllChannelObserver(dropObserver);
            }
        }
        attached = false;
        LOGGER.info("Crimson WebSocket detached from the WebSockets add-on");
    }

    /**
     * Handles one frame.
     *
     * @param channelId channel id
     * @param message frame
     * @param initiator frame source
     */
    void onMessageFrame(
            int channelId, WebSocketMessage message, WebSocketProxy.Initiator initiator) {
        if (message == null) {
            return;
        }
        // ZAP calls this for each fragment. Only the last call holds the full message.
        if (!message.isFinished()) {
            fragmented.put(message, Boolean.TRUE);
            return;
        }
        // The observer runs after this call for an injected frame. Tell it to skip the frame.
        if (initiator != WebSocketProxy.Initiator.PROXY) {
            injected.put(message, Boolean.TRUE);
        }
        boolean isFragmented = fragmented.remove(message) != null;
        if (!store.isCapturing()) {
            return;
        }
        String direction =
                message.getDirection() == WebSocketMessage.Direction.OUTGOING ? "c2s" : "s2c";
        // Read the payload. Binary and unreadable frames keep their raw bytes.
        FrameCapture.Captured captured =
                FrameCapture.read(
                        message.getOpcode(), message::getPayload, message::getReadablePayload);
        String payload = captured.getPayload();
        String error = captured.getError();
        byte[] raw = captured.getRaw();

        String forwarded = payload;
        boolean mutated = false;
        // Injected and replayed frames must not pass through the rules a second time.
        // ZAP already forwarded the first fragments, so a change breaks the protocol.
        if (isFragmented) {
            error = (error == null ? "" : error + "; ") + "rules:skipped on a fragmented message";
        } else if (payload != null && initiator != WebSocketProxy.Initiator.MANUAL_REQUEST) {
            try {
                RuleEngine.Applied applied =
                        rules.apply(payload, channelId, direction, message.getOpcode());
                if (!applied.getErrors().isEmpty()) {
                    error =
                            (error == null ? "" : error + "; ")
                                    + "rules:"
                                    + applied.getErrorText();
                }
                if (applied.isChanged()) {
                    try {
                        message.setReadablePayload(applied.getPayload());
                        forwarded = applied.getPayload();
                        mutated = true;
                    } catch (Exception e) {
                        error =
                                (error == null ? "" : error + "; ")
                                        + "mutation:"
                                        + e.getClass().getSimpleName();
                    }
                }
            } catch (RuntimeException | StackOverflowError e) {
                error =
                        (error == null ? "" : error + "; ")
                                + "mutation:"
                                + e.getClass().getSimpleName();
            }
        }
        FrameRecord record =
                store.add(
                        channelId,
                        direction,
                        message.getOpcode(),
                        payload,
                        forwarded,
                        mutated,
                        error,
                        raw);
        Consumer<FrameRecord> observer = frameObserver;
        if (observer != null) {
            observer.accept(record);
        }
    }

    /**
     * Tells whether a drop rule must ignore a frame. A fragment, a fragmented message and an
     * injected frame must not be dropped. They must not use up a rule count.
     *
     * @param message frame that the observer received
     * @return true when the observer must forward the frame
     */
    public boolean isDropExempt(WebSocketMessage message) {
        if (!message.isFinished()) {
            fragmented.put(message, Boolean.TRUE);
            return true;
        }
        return fragmented.containsKey(message) || injected.containsKey(message);
    }

    /** Returns true when a drop rule matches this frame. The observer calls this before forward. */
    public boolean shouldDrop(int channelId, String direction, int opcode, String payload) {
        return rules.shouldDrop(payload, channelId, direction, opcode);
    }

    /**
     * Tracks channel proxies for injection.
     *
     * @param state proxy state
     * @param proxy the proxy, or null
     */
    void onStateChange(WebSocketProxy.State state, WebSocketProxy proxy) {
        if (proxy == null) {
            return;
        }
        if (state == WebSocketProxy.State.OPEN) {
            proxies.put(proxy.getChannelId(), proxy);
        } else if (state == WebSocketProxy.State.CLOSED
                || state == WebSocketProxy.State.EXCLUDED) {
            proxies.remove(proxy.getChannelId());
        }
    }

    /**
     * Returns the connected WebSocket channels.
     *
     * @return channel list, or an empty list when the add-on is unavailable
     */
    public List<WebSocketChannelDTO> channels() {
        return allChannels().stream().filter(WebSocketChannelDTO::isConnected).toList();
    }

    /**
     * Returns every WebSocket channel ZAP knows, including closed channels. The captured
     * handshake of a closed channel stays available for active tests and alerts.
     *
     * @return channel list, or an empty list when the add-on is unavailable
     */
    public List<WebSocketChannelDTO> allChannels() {
        ExtensionWebSocket websocket = websocketExtension();
        if (websocket == null) {
            return List.of();
        }
        try {
            return websocket.getChannels(new WebSocketChannelDTO());
        } catch (Exception e) {
            // ZAP closes the database during a session change. The panel asks again later.
            if (isClosedConnection(e)) {
                LOGGER.debug("Cannot list WebSocket channels: the database is closed", e);
            } else {
                LOGGER.warn("Failed to list WebSocket channels", e);
            }
            return List.of();
        }
    }

    /** True when a cause of the error is a closed database connection. */
    static boolean isClosedConnection(Throwable error) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (t instanceof java.sql.SQLNonTransientConnectionException) {
                return true;
            }
        }
        return false;
    }

    /**
     * Finds one channel by id, including a closed channel.
     *
     * @param channelId channel id
     * @return the channel, or null when not found
     */
    public WebSocketChannelDTO findChannel(int channelId) {
        for (WebSocketChannelDTO channel : allChannels()) {
            if (channel.getId() != null && channel.getId() == channelId) {
                return channel;
            }
        }
        return null;
    }

    /**
     * Sends a text frame into a channel.
     *
     * @param channelId channel id
     * @param direction {@code c2s} or {@code s2c}
     * @param opcode frame opcode
     * @param message payload
     * @return true when the frame was sent
     * @throws IOException when the channel write fails
     */
    public boolean inject(int channelId, String direction, int opcode, String message)
            throws IOException {
        if (!isValidDirection(direction)) {
            throw new IllegalArgumentException("direction must be c2s or s2c");
        }
        if (message == null) {
            throw new IllegalArgumentException("message must not be null");
        }
        return injectBytes(channelId, direction, opcode, message.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Sends a raw frame into a channel.
     *
     * @param channelId channel id
     * @param direction {@code c2s} or {@code s2c}
     * @param opcode frame opcode
     * @param payload raw payload bytes
     * @return true when the frame was sent
     * @throws IOException when the channel write fails
     */
    public boolean injectBytes(int channelId, String direction, int opcode, byte[] payload)
            throws IOException {
        if (!isValidDirection(direction)) {
            throw new IllegalArgumentException("direction must be c2s or s2c");
        }
        WebSocketProxy proxy = proxies.get(channelId);
        if (proxy == null) {
            return false;
        }
        checkAttackAllowed(channelId);
        byte[] data = payload == null ? new byte[0] : payload;
        WebSocketMessageDTO dto = new WebSocketMessageDTO(proxy.getDTO());
        dto.setOutgoing("c2s".equalsIgnoreCase(direction));
        dto.setOpcode(opcode);
        if (opcode == FrameCapture.OPCODE_BINARY) {
            dto.setPayload(data);
        } else {
            dto.setPayload(new String(data, StandardCharsets.UTF_8));
        }
        dto.setPayloadLength(data.length);
        // sendAndNotify tells the ZAP observers and the WebSockets tab about the frame.
        try {
            proxy.sendAndNotify(dto, WebSocketProxy.Initiator.MANUAL_REQUEST);
            return true;
        } catch (IOException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new IOException("cannot send the frame: " + e.getMessage(), e);
        }
    }

    private static boolean isValidDirection(String direction) {
        return "c2s".equalsIgnoreCase(direction) || "s2c".equalsIgnoreCase(direction);
    }

    /** Tells other add-ons that a replay ran on the channel of a frame. */
    private boolean published(FrameRecord record, boolean sent) {
        if (sent) {
            for (var channel : channels()) {
                if (channel.getId() != null
                        && channel.getId().longValue() == record.getChannelId()) {
                    synchronized (publishLock) {
                        // A replay can end after the unload. Do not publish then.
                        if (!publishStopped) {
                            CoverageEvents.publish(
                                    "WSTG-CLNT-10", "GET", channel.getUrl(), "", true);
                        }
                    }
                }
            }
        }
        return sent;
    }

    /**
     * Replays a captured frame.
     *
     * @param id frame id
     * @param direction optional direction override; null or empty uses the original
     * @return true when the frame was sent
     * @throws IOException when the channel write fails
     */
    public boolean replay(long id, String direction) throws IOException {
        FrameRecord record = store.get(id);
        if (record == null) {
            return false;
        }
        String targetDirection =
                direction == null || direction.isEmpty() ? record.getDirection() : direction;
        if (!isValidDirection(targetDirection)) {
            throw new IllegalArgumentException("direction must be c2s or s2c");
        }
        String payload = record.getForwarded() != null ? record.getForwarded() : record.getPayload();
        if (payload != null) {
            return published(
                    record, inject(record.getChannelId(), targetDirection, record.getOpcode(), payload));
        }
        byte[] raw = record.getRawPayload();
        if (raw != null) {
            return published(
                    record,
                    injectBytes(record.getChannelId(), targetDirection, record.getOpcode(), raw));
        }
        return false;
    }

    /**
     * Refuses active injection or replay in Safe mode and for out-of-scope targets in Protected
     * mode. Both modes also refuse a channel with an unknown URL.
     *
     * @param channelId target channel
     * @throws IllegalStateException when the ZAP mode or scope blocks the action
     */
    public void checkAttackAllowed(int channelId) {
        String url = null;
        WebSocketChannelDTO channel = findChannel(channelId);
        if (channel != null) {
            url = channel.getUrl();
        }
        if ((url == null || url.isBlank()) && proxies.containsKey(channelId)) {
            WebSocketProxy proxy = proxies.get(channelId);
            if (proxy != null && proxy.getDTO() != null) {
                url = proxy.getDTO().getUrl();
            }
        }
        if (url != null && !url.isBlank()) {
            String target = url;
            try {
                target =
                        com.crimsonwall.crimsonwebsocket.active.HandshakeCapture.toWsUri(url)
                                .toString();
            } catch (RuntimeException e) {
                // Use the captured URL when it cannot be parsed.
            }
            new com.crimsonwall.crimsonwebsocket.active.SafetyGate().checkTarget(target);
        } else {
            new com.crimsonwall.crimsonwebsocket.active.SafetyGate().checkUnknownTarget();
        }
    }

    /**
     * Runs the automatic "scan this channel" workflow and sends findings to the sink.
     *
     * @param channelId captured channel id
     * @param insecureTls true to accept any server certificate
     * @return the aggregated scenario result
     */
    public com.crimsonwall.crimsonwebsocket.scenario.ScenarioResult scanChannel(
            int channelId, boolean insecureTls) {
        if (channelId < 0) {
            throw new IllegalArgumentException("Select a captured channel first.");
        }
        com.crimsonwall.crimsonwebsocket.active.HandshakeContext baseline =
                com.crimsonwall.crimsonwebsocket.active.HandshakeCapture
                        .forChannel(this, channelId)
                        .orElseThrow(
                                () ->
                                        new IllegalArgumentException(
                                                "Channel "
                                                        + channelId
                                                        + " has no captured handshake."));
        new com.crimsonwall.crimsonwebsocket.active.SafetyGate().check(baseline);
        com.crimsonwall.crimsonwebsocket.profile.Profile profile = getActiveProfile();
        if (profile == null) {
            try {
                profile =
                        com.crimsonwall.crimsonwebsocket.profile.ProfileLoader.fromResource(
                                "owasp-default");
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        java.util.List<FrameRecord> frames =
                store.list(channelId, 0L, store.getMaxFrames());
        com.crimsonwall.crimsonwebsocket.scenario.ScenarioOptions options =
                com.crimsonwall.crimsonwebsocket.scenario.ScenarioOptions.builder()
                        .runCswsh(true)
                        .runTransport(true)
                        .runAuthReplay(false)
                        .frames(frames)
                        .build();
        return com.crimsonwall.crimsonwebsocket.scenario.AutoScanner.scan(
                new com.crimsonwall.crimsonwebsocket.active.ActiveWsClient(
                        java.time.Duration.ofSeconds(10), insecureTls),
                baseline,
                channelId,
                profile,
                frames,
                options,
                findingSink);
    }

    /** Clears captured frames from memory and from the session database. */
    public void clearFrames() {
        store.clear();
        AnalysisFeature current = analysis;
        if (current != null) {
            current.clearStoredFrames();
        }
    }

    /** Returns the active analysis profile, or null when analysis is not ready. */
    public com.crimsonwall.crimsonwebsocket.profile.Profile getActiveProfile() {
        AnalysisFeature current = analysis;
        return current == null ? null : current.getProfile();
    }

    /** Returns the background scan manager. */
    public com.crimsonwall.crimsonwebsocket.scenario.BackgroundScanManager getScanManager() {
        return scans;
    }

    /** Returns the shared selected channel id, or -1. */
    public int getSelectedChannelId() {
        return selectedChannelId;
    }

    /** Sets the shared channel id and updates the toolbar and tab selectors. */
    public void setSelectedChannelId(int channelId) {
        selectedChannelId = channelId;
        com.crimsonwall.crimsonwebsocket.ui.UiPreferences.setSelectedChannel(channelId);
        onEventThread(
                () -> {
                    CrimsonWebSocketPanel current = panel;
                    if (current != null) {
                        current.selectChannel(channelId);
                    }
                    ComposerPanel composer = composerPanel;
                    if (composer != null) {
                        composer.selectChannel(channelId);
                    }
                    FuzzerPanel fuzzer = fuzzerPanel;
                    if (fuzzer != null) {
                        fuzzer.selectChannel(channelId);
                    }
                    ActiveTestsPanel active = activePanel;
                    if (active != null) {
                        active.selectChannel(channelId);
                    }
                });
    }

    /** Selects a channel in the tabs that have their own channel selector. */
    public void syncSharedChannel(int channelId) {
        setSelectedChannelId(channelId);
    }

    /** Reloads the channel selectors in every tab and in the shared toolbar. */
    public void refreshChannelLists() {
        onEventThread(
                () -> {
                    CrimsonWebSocketPanel current = panel;
                    if (current != null) {
                        current.refreshChannels();
                    }
                    ComposerPanel composer = composerPanel;
                    if (composer != null) {
                        composer.refreshChannels(-1);
                    }
                    FuzzerPanel fuzzer = fuzzerPanel;
                    if (fuzzer != null) {
                        fuzzer.refreshChannels(-1);
                    }
                    ActiveTestsPanel active = activePanel;
                    if (active != null) {
                        active.refreshChannels(-1);
                    }
                });
    }

    /** Returns the analysis feature, or null before it is registered. */
    public com.crimsonwall.crimsonwebsocket.analyze.AnalysisFeature getAnalysisFeature() {
        return analysis;
    }

    /** Returns true when passive scan is on. */
    public boolean isPassiveScan() {
        AnalysisFeature current = analysis;
        return current != null && current.isPassiveScan();
    }

    /**
     * Registers a listener that runs when the active profile changes.
     *
     * @param listener the listener to run
     */
    public void addProfileListener(Runnable listener) {
        if (listener != null) {
            profileListeners.add(listener);
        }
    }

    /** Tells listeners that the active profile changed. */
    public void notifyProfileChanged() {
        for (Runnable listener : profileListeners) {
            try {
                listener.run();
            } catch (RuntimeException e) {
                LOGGER.debug("Profile listener failed", e);
            }
        }
    }

    /** Turns passive scan on or off. */
    public void setPassiveScan(boolean enabled) {
        AnalysisFeature current = analysis;
        if (current != null) {
            current.setPassiveScan(enabled);
        }
    }

    /**
     * Replaces the mutation rules.
     *
     * @param json JSON array
     * @return the number of rules loaded
     */
    public int setRules(String json) {
        int count = rules.setFromJson(json);
        RuleStore.save(rules);
        return count;
    }

    /** Removes all mutation rules and the saved rules file. */
    public void clearRules() {
        rules.clear();
        RuleStore.clear(RuleStore.defaultPath());
    }

    /** Returns the rules as JSON. */
    public String rulesJson() {
        return rules.toJson();
    }

    public FrameStore getStore() {
        return store;
    }

    public RuleEngine getRules() {
        return rules;
    }

    public Map<Integer, WebSocketProxy> getProxies() {
        return proxies;
    }

    /**
     * Returns the tab host for the main panel.
     *
     * @return the panel, or a no-op host when ZAP runs without a view
     */
    public FeatureTabHost getTabHost() {
        CrimsonWebSocketPanel current = panel;
        return current != null ? current : FeatureTabHost.NO_OP;
    }

    /**
     * Returns the API, so a workstream can add its API module.
     *
     * @return the API implementor
     */
    public CrimsonWebSocketAPI getApi() {
        return api;
    }

    /**
     * Fills the composer tab and shows it.
     *
     * @param channelId channel id
     * @param direction {@code c2s} or {@code s2c}
     * @param payload frame payload
     */
    public void sendToComposer(int channelId, String direction, String payload) {
        sendToComposer(channelId, direction, payload, 1);
    }

    /**
     * Fills the composer tab with the frame opcode and shows it.
     *
     * @param channelId channel id
     * @param direction direction
     * @param payload payload
     * @param opcode frame opcode
     */
    public void sendToComposer(int channelId, String direction, String payload, int opcode) {
        ComposerPanel target = composerPanel;
        if (target != null) {
            setSelectedChannelId(channelId);
            onEventThread(
                    () -> {
                        target.prefill(channelId, direction, payload, opcode);
                        showTab(target);
                    });
        }
    }

    /**
     * Fills the fuzzer tab and shows it.
     *
     * @param channelId channel id, which gives the handshake headers
     * @param url channel URL
     * @param payload frame payload, used as the template
     */
    public void sendToFuzzer(int channelId, String url, String payload) {
        FuzzerPanel target = fuzzerPanel;
        if (target != null) {
            setSelectedChannelId(channelId);
            onEventThread(
                    () -> {
                        target.prefill(channelId, url, payload);
                        showTab(target);
                    });
        }
    }

    /**
     * Selects a channel in the active tests tab and shows it. The tab then builds the baseline
     * handshake from the captured upgrade request.
     *
     * @param channelId channel id
     */
    public void sendToActiveTests(int channelId) {
        ActiveTestsPanel target = activePanel;
        if (target != null) {
            setSelectedChannelId(channelId);
            onEventThread(
                    () -> {
                        target.refreshChannels(channelId);
                        showTab(target);
                    });
        }
    }

    private void showTab(java.awt.Component body) {
        CrimsonWebSocketPanel current = panel;
        if (current != null) {
            current.selectFeatureTab(body);
        }
    }

    private static void onEventThread(Runnable action) {
        if (java.awt.EventQueue.isDispatchThread()) {
            action.run();
        } else {
            java.awt.EventQueue.invokeLater(action);
        }
    }

    /**
     * Sets the observer that gets each captured frame.
     *
     * @param observer the observer, or null to remove it
     */
    public void setFrameObserver(Consumer<FrameRecord> observer) {
        this.frameObserver = observer;
    }

    /** Returns the current finding sink. */
    public FindingSink getFindingSink() {
        return findingSink;
    }

    /**
     * Installs the finding sink. A null value restores the no-op sink.
     *
     * @param sink the sink to use
     */
    public void setFindingSink(FindingSink sink) {
        this.findingSink = sink == null ? FindingSink.NO_OP : sink;
    }

    @Override
    public String getAuthor() {
        return "Renico Koen / CrimsonWall";
    }

    @Override
    public String getDescription() {
        return "Protocol-agnostic WebSocket frame capture, mutation, injection and replay for ZAP.";
    }

    @Override
    public URL getURL() {
        try {
            return URI.create("https://github.com/crimsonwall/crimsonwebsocket").toURL();
        } catch (Exception e) {
            return null;
        }
    }
}
