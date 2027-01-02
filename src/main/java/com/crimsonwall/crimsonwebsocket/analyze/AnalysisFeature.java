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
package com.crimsonwall.crimsonwebsocket.analyze;

import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.core.FeatureTabHost;
import com.crimsonwall.crimsonwebsocket.core.FindingSink;
import com.crimsonwall.crimsonwebsocket.db.TableFinding;
import com.crimsonwall.crimsonwebsocket.db.TableFrame;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import com.crimsonwall.crimsonwebsocket.profile.ProfileLoader;
import com.crimsonwall.crimsonwebsocket.active.HandshakeCapture;
import com.crimsonwall.crimsonwebsocket.ui.Msg;
import com.crimsonwall.crimsonwebsocket.ui.analyze.ChecksTab;
import com.crimsonwall.crimsonwebsocket.ui.analyze.FindingsTab;
import com.crimsonwall.crimsonwebsocket.ui.analyze.FramesTab;
import com.crimsonwall.crimsonwebsocket.ui.analyze.RulesTab;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.ZAP;
import org.zaproxy.zap.eventBus.Event;
import org.zaproxy.zap.eventBus.EventConsumer;
import org.zaproxy.zap.extension.alert.AlertEventPublisher;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;
import org.zaproxy.zap.extension.websocket.pscan.WebSocketScanHelper;

/**
 * Workstream A feature. It owns the tables, the check engine, the sink, the API module and the
 * analysis tabs. The extension creates it and calls {@link #register}.
 */
public final class AnalysisFeature {

    private static final Logger LOGGER = LogManager.getLogger(AnalysisFeature.class);

    /** Name of the bundled profile that loads at start. */
    public static final String DEFAULT_PROFILE = "owasp-default";

    private static final int PASSIVE_QUEUE_TASKS = 512;
    private static final long PASSIVE_QUEUE_BYTES = 16L * 1024 * 1024;
    private static final int DB_QUEUE_TASKS = 2000;
    private static final long DB_QUEUE_BYTES = 32L * 1024 * 1024;

    private final ExtensionCrimsonWebSocket extension;
    private final TableFrame tableFrame = new TableFrame();
    private final TableFinding tableFinding = new TableFinding();
    private final AlertFindingSink sink = new AlertFindingSink(tableFinding);
    private final CheckEngine engine = CheckEngine.withDefaults();
    private final PassiveScanner passive =
            new PassiveScanner(engine, this::getProfile, () -> getExtensionSink());
    private final ExecutorService passiveExecutor = newDaemonExecutor(
            "crimson-passive-scan", PASSIVE_QUEUE_TASKS);
    private final ExecutorService dbExecutor =
            newDaemonExecutor("crimson-frame-store", DB_QUEUE_TASKS);
    private final AtomicLong passiveBytes = new AtomicLong();
    private final AtomicLong dbBytes = new AtomicLong();
    private final AtomicInteger passiveDropped = new AtomicInteger();
    private final AtomicInteger dbDropped = new AtomicInteger();
    private final AtomicLong sessionGeneration = new AtomicLong();
    private volatile boolean nativePassive;

    private volatile Profile profile;
    private volatile FramesTab framesTab;
    private volatile ChecksTab checksTab;
    private volatile FindingsTab findingsTab;
    private EventConsumer alertEventConsumer;

    /**
     * Creates the feature.
     *
     * @param extension the owner extension
     */
    public AnalysisFeature(ExtensionCrimsonWebSocket extension) {
        this.extension = extension;
        try {
            this.profile = ProfileLoader.fromResource(DEFAULT_PROFILE);
        } catch (IOException | IllegalArgumentException e) {
            LOGGER.warn("Cannot load the default profile", e);
            this.profile =
                    new Profile(
                            "empty",
                            Map.of(),
                            List.of(),
                            new Profile.OracleSettings(List.of(), 0L));
        }
    }

    private static ExecutorService newDaemonExecutor(String name, int queueCapacity) {
        return new ThreadPoolExecutor(
                1,
                1,
                0L,
                TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(queueCapacity),
                runnable -> {
                    Thread thread = new Thread(runnable, name);
                    thread.setDaemon(true);
                    return thread;
                },
                new ThreadPoolExecutor.AbortPolicy());
    }

    /**
     * Wires the feature into the extension hook.
     *
     * @param hook the extension hook
     */
    public void register(ExtensionHook hook) {
        // Add the tables to the ZAP session database.
        try {
            Model.getSingleton().getDb().addDatabaseListener(tableFrame);
            Model.getSingleton().getDb().addDatabaseListener(tableFinding);
            // ZAP opened the database already, and a close removes the listeners. Each table
            // asks for the present database before it reads or writes.
            var database = Model.getSingleton().getDb();
            tableFrame.follow(database::getDatabaseServer);
            tableFinding.follow(database::getDatabaseServer);
        } catch (RuntimeException e) {
            LOGGER.warn("Cannot register the database tables; frames are not saved", e);
        }
        // Save each frame off the proxy thread and scan it on a bounded worker queue.
        extension.setFrameObserver(
                frame -> {
                    enqueueDb(frame);
                    enqueuePassive(frame);
                });
        sink.setUriResolver(this::channelUrl);
        sink.setHandshakeResolver(this::resolveHandshake);
        extension.setFindingSink(sink);
        extension.getApi().addModule(new AnalysisApiModule(this));
        registerAlertEvents();

        if (extension.getTabHost() != FeatureTabHost.NO_OP) {
            FramesTab frames = new FramesTab(extension.getStore(), extension);
            this.framesTab = frames;
            ChecksTab checks = new ChecksTab(this, extension.getStore(), frames);
            this.checksTab = checks;
            FindingsTab findings =
                    new FindingsTab(this, extension.getStore(), frames, extension);
            this.findingsTab = findings;
            extension.getTabHost().addFeatureTab(Msg.get("crimsonwebsocket.tab.frames"), null, frames);
            extension.getTabHost().addFeatureTab(Msg.get("crimsonwebsocket.tab.checks"), null, checks);
            extension.getTabHost().addFeatureTab(Msg.get("crimsonwebsocket.tab.findings"), null, findings);
            extension.getTabHost().addFeatureTab(Msg.get("crimsonwebsocket.tab.rules"), null, new RulesTab(extension));
        }
    }

    private void enqueueDb(FrameRecord frame) {
        long generation = sessionGeneration.get();
        long size = frameSize(frame);
        if (dbBytes.get() + size > DB_QUEUE_BYTES) {
            if (dbDropped.incrementAndGet() % 100 == 1) {
                LOGGER.debug("Frame database queue is full; dropping frame {}", frame.getId());
            }
            return;
        }
        dbBytes.addAndGet(size);
        try {
            dbExecutor.execute(
                    () -> {
                        try {
                            if (sessionGeneration.get() == generation) {
                                tableFrame.insert(frame);
                            }
                        } finally {
                            dbBytes.addAndGet(-size);
                        }
                    });
        } catch (RejectedExecutionException e) {
            dbBytes.addAndGet(-size);
            LOGGER.debug("Frame database queue is closed");
        }
    }

    private void enqueuePassive(FrameRecord frame) {
        if (nativePassive) {
            return;
        }
        long size = frameSize(frame);
        if (passiveBytes.get() + size > PASSIVE_QUEUE_BYTES) {
            if (passiveDropped.incrementAndGet() % 100 == 1) {
                LOGGER.debug("Passive scan queue is full; dropping frame {}", frame.getId());
            }
            return;
        }
        passiveBytes.addAndGet(size);
        try {
            passiveExecutor.execute(
                    () -> {
                        try {
                            if (!nativePassive) {
                                passive.onFrame(frame);
                            }
                        } finally {
                            passiveBytes.addAndGet(-size);
                        }
                    });
        } catch (RejectedExecutionException e) {
            passiveBytes.addAndGet(-size);
            LOGGER.debug("Passive scan queue is closed");
        }
    }

    private static long frameSize(FrameRecord frame) {
        long size = 64L;
        String payload = frame.getPayload();
        String forwarded = frame.getForwarded();
        if (payload != null) {
            size += payload.length() * 2L;
        }
        if (forwarded != null && forwarded != payload) {
            size += forwarded.length() * 2L;
        }
        byte[] raw = frame.getRawPayload();
        if (raw != null) {
            size += raw.length;
        }
        return size;
    }

    private void registerAlertEvents() {
        try {
            EventConsumer consumer =
                    new EventConsumer() {
                        @Override
                        public void eventReceived(Event event) {
                            if (event == null) {
                                return;
                            }
                            if (AlertEventPublisher.ALL_ALERTS_REMOVED_EVENT.equals(
                                    event.getEventType())) {
                                sink.clear();
                                tableFinding.deleteAll();
                                FindingsTab tab = findingsTab;
                                if (tab != null) {
                                    tab.reset();
                                }
                                return;
                            }
                            if (AlertEventPublisher.ALERT_REMOVED_EVENT.equals(
                                    event.getEventType())) {
                                Map<String, String> params = event.getParameters();
                                if (params == null) {
                                    return;
                                }
                                String alertId = params.get(AlertEventPublisher.ALERT_ID);
                                if (alertId != null) {
                                    try {
                                        if (sink.removeByAlertId(Integer.parseInt(alertId))) {
                                            FindingsTab tab = findingsTab;
                                            if (tab != null) {
                                                tab.reset();
                                            }
                                        }
                                    } catch (NumberFormatException ignored) {
                                        // Ignore a malformed event id.
                                    }
                                }
                            }
                        }
                    };
            alertEventConsumer = consumer;
            ZAP.getEventBus()
                    .registerConsumer(
                            consumer,
                            AlertEventPublisher.NAME,
                            AlertEventPublisher.ALERT_REMOVED_EVENT,
                            AlertEventPublisher.ALL_ALERTS_REMOVED_EVENT);
        } catch (Throwable e) {
            LOGGER.debug("Alert event synchronization is not available", e);
        }
    }

    private AlertFindingSink.AlertTarget resolveHandshake(int channelId) {
        WebSocketChannelDTO channel = extension.findChannel(channelId);
        if (channel == null) {
            return null;
        }
        String uri = channelUrl(channel);
        HistoryReference reference = channel.getHandshakeReference();
        HttpMessage message = null;
        if (reference != null) {
            try {
                message = reference.getHttpMessage();
            } catch (Exception e) {
                LOGGER.debug("Cannot read handshake for channel {}", channelId, e);
            }
        }
        return new AlertFindingSink.AlertTarget(uri, message, reference);
    }

    /** Waits for queued passive scans before the session state changes. */
    private void drainPassive() {
        drainExecutor(passiveExecutor, "passive scan");
    }

    /** Waits for queued frame inserts before the session state changes. */
    private void drainDb() {
        drainExecutor(dbExecutor, "frame database");
    }

    private static void drainExecutor(ExecutorService executor, String label) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        try {
            if (executor instanceof ThreadPoolExecutor pool) {
                while ((!pool.getQueue().isEmpty() || pool.getActiveCount() > 0)
                        && System.nanoTime() < deadline) {
                    Thread.sleep(10L);
                }
                if (!pool.getQueue().isEmpty() || pool.getActiveCount() > 0) {
                    LOGGER.warn("{} drain timed out with work still queued", label);
                }
            } else {
                executor.submit(() -> {}).get(5, TimeUnit.SECONDS);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (java.util.concurrent.ExecutionException
                | TimeoutException
                | RejectedExecutionException e) {
            LOGGER.debug("{} drain did not finish", label, e);
        }
    }

    /** Drains queued work before the session database switches to the new session. */
    public void onSessionAboutToChange() {
        drainPassive();
        drainDb();
    }

    /** Loads the saved frames and findings of a new session. */
    public void onSessionChanged() {
        drainPassive();
        drainDb();
        sessionGeneration.incrementAndGet();
        sink.clear();
        passive.reset();
        FramesTab tab = framesTab;
        if (tab != null) {
            tab.reset();
        }
        ChecksTab checks = checksTab;
        if (checks != null) {
            checks.reset();
        }
        FindingsTab findings = findingsTab;
        if (findings != null) {
            findings.reset();
        }
        for (FrameRecord record :
                tableFrame.loadNewest(
                        extension.getStore().getMaxFrames(),
                        extension.getStore().getMaxBytes())) {
            extension.getStore().restore(record);
        }
        sink.restore(tableFinding.loadLast(AlertFindingSink.MAX_KEPT));
    }

    /** Deletes saved frames from the session database. */
    public void clearStoredFrames() {
        drainDb();
        tableFrame.deleteAll();
    }

    /** Clears all findings from memory and from the session database. */
    public void clearFindings() {
        drainPassive();
        sink.clear();
        tableFinding.deleteAll();
        FindingsTab findings = findingsTab;
        if (findings != null) {
            findings.reset();
        }
        ChecksTab checks = checksTab;
        if (checks != null) {
            checks.reset();
        }
    }

    /** Returns how many frames were dropped from the passive scan queue. */
    public int getPassiveDropped() {
        return passiveDropped.get();
    }

    /** Returns how many frames were dropped from the database queue. */
    public int getDbDropped() {
        return dbDropped.get();
    }

    /** Returns queued passive scan bytes. */
    public long getPendingPassiveBytes() {
        return passiveBytes.get();
    }

    /** Returns queued database bytes. */
    public long getPendingDbBytes() {
        return dbBytes.get();
    }

    /** Returns passive scan timeout count. */
    public int getPassiveTimeouts() {
        return passive.getTimeoutCount();
    }

    /** Returns alert ids and keys for alert event synchronization. */
    public AlertFindingSink getSink() {
        return sink;
    }

    private String channelUrl(int channelId) {
        WebSocketChannelDTO channel = extension.findChannel(channelId);
        return channel == null ? null : channelUrl(channel);
    }

    private static String channelUrl(WebSocketChannelDTO channel) {
        String url = channel == null ? null : channel.getUrl();
        if (url == null || url.isBlank()) {
            return null;
        }
        try {
            return HandshakeCapture.toWsUri(url).toString();
        } catch (RuntimeException e) {
            return url;
        }
    }

    /** Stops the feature and removes the database listeners. */
    public void unload() {
        extension.setFrameObserver(null);
        drainPassive();
        drainDb();
        passiveExecutor.shutdownNow();
        dbExecutor.shutdownNow();
        FramesTab tab = framesTab;
        if (tab != null) {
            tab.stop();
        }
        FindingsTab findings = findingsTab;
        if (findings != null) {
            findings.stop();
        }
        if (alertEventConsumer != null) {
            try {
                ZAP.getEventBus().unregisterConsumer(alertEventConsumer);
            } catch (Throwable e) {
                LOGGER.debug("Cannot unregister alert event consumer", e);
            }
            alertEventConsumer = null;
        }
        try {
            Model.getSingleton().getDb().removeDatabaseListener(tableFrame);
            Model.getSingleton().getDb().removeDatabaseListener(tableFinding);
        } catch (RuntimeException e) {
            LOGGER.debug("Cannot remove the database listeners", e);
        }
    }

    /**
     * Runs the checks of the loaded profile over the captured frames.
     *
     * @param raise true to send findings to the real sink; false to only report
     * @return one result for each check
     */
    public List<CheckResult> runChecks(boolean raise) {
        List<FrameRecord> frames =
                extension.getStore().list(null, 0L, extension.getStore().getMaxFrames());
        FindingSink target = raise ? extension.getFindingSink() : FindingSink.NO_OP;
        return engine.run(profile, frames, channelUrls(), target);
    }

    private Map<Integer, String> channelUrls() {
        Map<Integer, String> urls = new LinkedHashMap<>();
        for (WebSocketChannelDTO channel : extension.allChannels()) {
            if (channel.getId() != null && channel.getUrl() != null) {
                urls.put(channel.getId(), channelUrl(channel));
            }
        }
        return urls;
    }

    private FindingSink getExtensionSink() {
        return extension.getFindingSink();
    }

    /** Returns true when new frames are checked as they arrive. */
    public boolean isPassiveScan() {
        return passive.isEnabled();
    }

    /**
     * Turns the passive scan of new frames on or off.
     *
     * @param enabled true to check each new frame
     */
    public void setPassiveScan(boolean enabled) {
        passive.setEnabled(enabled);
    }

    /**
     * Infers message schemas from captured JSON or protocol-framed frames.
     *
     * @param channelId optional channel id, or null for all channels
     * @return inferred schemas
     */
    public List<JsonSchemaInferrer.Schema> schemas(Integer channelId) {
        List<FrameRecord> frames =
                extension
                        .getStore()
                        .list(channelId, 0L, extension.getStore().getMaxFrames());
        return JsonSchemaInferrer.infer(frames);
    }

    /**
     * Marks whether ZAP's native WebSocket passive scanner is handling new frames. When true the
     * in-add-on passive worker skips frames to avoid duplicate checks and alerts.
     *
     * @param value true when native passive scanning is registered
     */
    public void setNativePassive(boolean value) {
        this.nativePassive = value;
    }

    /** Returns true when native ZAP passive scanning is active. */
    public boolean isNativePassive() {
        return nativePassive;
    }

    /**
     * Runs the profile's payload checks from ZAP's native WebSocket passive scanner thread.
     *
     * @param helper native scan helper that raises the WebSocket alert
     * @param message captured WebSocket message
     */
    public void scanNativePassive(WebSocketScanHelper helper, WebSocketMessageDTO message) {
        // Stop capture also stops this scan.
        if (helper == null
                || message == null
                || !passive.isEnabled()
                || !extension.getStore().isCapturing()) {
            return;
        }
        FrameRecord frame = frameFrom(message);
        if (frame == null) {
            return;
        }
        List<Finding> found = passive.evaluate(frame);
        for (Finding raw : found) {
            // The native id is a number for one channel only. It is not an add-on frame id.
            Finding finding = withoutFrame(raw);
            try {
                if (sink.addWithoutAlert(finding)) {
                    int alertId = AlertFindingSink.raiseNativeAlert(helper, message, finding);
                    if (alertId > 0) {
                        sink.setAlertId(
                                com.crimsonwall.crimsonwebsocket.model.SecretMask
                                        .maskFinding(finding)
                                        .dedupeKey(),
                                alertId);
                    }
                }
            } catch (RuntimeException e) {
                LOGGER.debug("Native passive alert failed for check {}", finding.getCheckId(), e);
            }
        }
    }

    /** Returns a finding that does not point to a stored frame. */
    static Finding withoutFrame(Finding finding) {
        return finding.toBuilder().frameId(-1).build();
    }

    private static FrameRecord frameFrom(WebSocketMessageDTO message) {
        try {
            int channelId =
                    message.getChannel() != null && message.getChannel().getId() != null
                            ? message.getChannel().getId()
                            : -1;
            long id = message.getId() == null ? 0L : message.getId().longValue();
            long timestamp =
                    message.getTimestamp() == null
                            ? System.currentTimeMillis()
                            : message.getTimestamp();
            int opcode =
                    message.getOpcode() == null
                            ? WebSocketMessage.OPCODE_TEXT
                            : message.getOpcode();
            String direction =
                    Boolean.TRUE.equals(message.isOutgoing()) ? "c2s" : "s2c";
            Object rawPayload = message.getPayload();
            byte[] raw = rawPayload instanceof byte[] bytes ? bytes : null;
            String payload = null;
            if (opcode != WebSocketMessage.OPCODE_BINARY) {
                try {
                    payload = message.getReadablePayload();
                } catch (Exception ignored) {
                    // Fall back to the raw payload below.
                }
                if (payload == null && rawPayload instanceof String text) {
                    payload = text;
                }
                if (payload == null && raw != null) {
                    payload = new String(raw, StandardCharsets.UTF_8);
                }
            } else if (rawPayload instanceof String text) {
                raw = text.getBytes(StandardCharsets.UTF_8);
            }
            int length =
                    message.getPayloadLength() != null
                            ? message.getPayloadLength()
                            : payload != null
                                    ? payload.getBytes(StandardCharsets.UTF_8).length
                                    : raw == null ? 0 : raw.length;
            return new FrameRecord(
                    id,
                    channelId,
                    direction,
                    opcode,
                    timestamp,
                    length,
                    payload,
                    payload,
                    false,
                    null,
                    raw);
        } catch (RuntimeException e) {
            LOGGER.debug("Cannot convert native WebSocket message for passive checks", e);
            return null;
        }
    }

    /** Returns the findings that the sink holds. */
    public List<Finding> findings() {
        return sink.findings();
    }

    /** Registers a listener that runs when the active profile changes. */
    public void addProfileListener(Runnable listener) {
        extension.addProfileListener(listener);
    }

    /** Returns the loaded profile. */
    public Profile getProfile() {
        return profile;
    }

    /**
     * Loads a bundled profile.
     *
     * @param name profile name without the suffix
     * @return the name of the loaded profile
     * @throws IOException when the resource is missing
     */
    public String loadProfileResource(String name) throws IOException {
        this.profile = ProfileLoader.fromResource(name);
        extension.notifyProfileChanged();
        return profile.getName();
    }

    /**
     * Loads a profile from the safe profile directory. The API uses this method.
     *
     * @param path file path, relative to the profile directory
     * @return the name of the loaded profile
     * @throws IOException when the file cannot be read
     * @throws IllegalArgumentException when the path leaves the profile directory
     */
    public String loadProfileFile(String path) throws IOException {
        Path safe = ProfilePaths.resolve(ProfilePaths.defaultRoot(), path);
        this.profile = ProfileLoader.fromFile(safe);
        extension.notifyProfileChanged();
        return profile.getName();
    }

    /**
     * Loads a profile from a file that the user picked in a dialog. The path is not restricted.
     *
     * @param file the file the user chose
     * @return the name of the loaded profile
     * @throws IOException when the file cannot be read
     */
    public String loadProfileUserFile(Path file) throws IOException {
        this.profile = ProfileLoader.fromFile(file);
        extension.notifyProfileChanged();
        return profile.getName();
    }
}
