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

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.RegexGuard;
import com.crimsonwall.crimsonwebsocket.core.FindingSink;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Runs the frame content checks on each new frame.
 *
 * <p>Only the kinds that read frame payloads run here. The {@code transport} kind does not run,
 * because it reads the channel URL. The scanner builds each check once for a profile. It
 * evaluates the new frame only. It does not run the whole store again.
 *
 * <p>The {@code echoSecret} check needs the client frames that came before. The scanner keeps
 * a short, byte-bounded list of recent client frames for each channel and gives it to that
 * check only.
 */
public final class PassiveScanner {

    private static final Logger LOGGER = LogManager.getLogger(PassiveScanner.class);

    /** Check kinds that read frame payloads. */
    static final Set<String> PAYLOAD_KINDS = Set.of("regexFrame", "echoSecret", "largeFrame");

    private static final String HISTORY_KIND = "echoSecret";
    private static final int HISTORY_SIZE = 20;
    private static final long HISTORY_MAX_BYTES = 8L * 1024 * 1024;
    private static final int HISTORY_MAX_CHANNELS = 512;

    private final CheckEngine engine;
    private final Supplier<Profile> profileSource;
    private final Supplier<FindingSink> sinkSource;
    private final AtomicBoolean enabled = new AtomicBoolean(true);
    private final AtomicInteger timeouts = new AtomicInteger();
    private final Map<Integer, Deque<FrameRecord>> history = new LinkedHashMap<>();
    private long historyBytes;

    private Profile builtFor;
    private List<Check> checks = List.of();
    private List<String> kinds = List.of();

    /**
     * Creates the scanner. It starts in the enabled state.
     *
     * @param engine the engine that builds the checks
     * @param profileSource gives the active profile
     * @param sinkSource gives the sink that gets each finding
     */
    public PassiveScanner(
            CheckEngine engine, Supplier<Profile> profileSource, Supplier<FindingSink> sinkSource) {
        this.engine = engine;
        this.profileSource = profileSource;
        this.sinkSource = sinkSource;
    }

    /** Returns true when the scanner checks new frames. */
    public boolean isEnabled() {
        return enabled.get();
    }

    /**
     * Turns the scanner on or off.
     *
     * @param value true to check new frames
     */
    public void setEnabled(boolean value) {
        enabled.set(value);
    }

    /** Returns how many checks stopped at a regex deadline. */
    public int getTimeoutCount() {
        return timeouts.get();
    }

    /** Forgets the recent frames. Call it when the session changes. */
    public synchronized void reset() {
        history.clear();
        historyBytes = 0L;
        builtFor = null;
        checks = List.of();
        kinds = List.of();
        timeouts.set(0);
    }

    /**
     * Checks one new frame and sends findings to the sink. It does nothing when the scanner is
     * off.
     *
     * @param frame the new frame
     */
    public void onFrame(FrameRecord frame) {
        List<Finding> found = evaluate(frame);
        if (found.isEmpty()) {
            return;
        }
        try {
            FindingSink sink = sinkSource.get();
            for (Finding finding : found) {
                sink.add(finding);
            }
        } catch (RuntimeException e) {
            LOGGER.debug("Passive scan could not deliver findings", e);
        }
    }

    /**
     * Evaluates the checks on one new frame and returns the findings without sending them to the
     * sink. Native ZAP passive scanners use this so they can raise native WebSocket alerts.
     *
     * @param frame the new frame
     * @return findings from this frame, or an empty list when the scanner is off
     */
    public List<Finding> evaluate(FrameRecord frame) {
        List<Finding> found = new ArrayList<>();
        if (frame == null || !enabled.get()) {
            return found;
        }
        try {
            List<Check> current = entriesFor(profileSource.get());
            List<String> currentKinds = kinds;
            CheckContext single = new CheckContext(List.of(frame), Map.of());
            CheckContext withHistory = null;
            for (int i = 0; i < current.size(); i++) {
                Check check = current.get(i);
                CheckContext context = single;
                if (i < currentKinds.size() && HISTORY_KIND.equals(currentKinds.get(i))) {
                    if (withHistory == null) {
                        withHistory = new CheckContext(framesWithHistory(frame), Map.of());
                    }
                    context = withHistory;
                }
                try {
                    check.run(context, found::add);
                } catch (RegexGuard.RegexTimeoutException e) {
                    timeouts.incrementAndGet();
                    LOGGER.warn("Passive check {} stopped at the regex deadline", check.id());
                } catch (RuntimeException e) {
                    LOGGER.debug("Passive scan failed for a frame", e);
                }
            }
        } catch (RuntimeException e) {
            LOGGER.debug("Passive scan failed for a frame", e);
        } finally {
            remember(frame);
        }
        return found;
    }

    /** Builds the checks again only when the profile object changed. */
    private synchronized List<Check> entriesFor(Profile profile) {
        if (profile == builtFor) {
            return checks;
        }
        List<Check> built = new ArrayList<>();
        List<String> builtKinds = new ArrayList<>();
        if (profile != null) {
            for (Profile.CheckDef def : profile.getChecks()) {
                if (!PAYLOAD_KINDS.contains(def.getKind())) {
                    continue;
                }
                try {
                    Check check = engine.build(def);
                    if (check != null) {
                        built.add(check);
                        builtKinds.add(def.getKind());
                    }
                } catch (RuntimeException e) {
                    LOGGER.warn("Passive scan skips check {}: {}", def.getId(), e.getMessage());
                }
            }
        }
        builtFor = profile;
        checks = List.copyOf(built);
        kinds = List.copyOf(builtKinds);
        return checks;
    }

    private synchronized List<FrameRecord> framesWithHistory(FrameRecord frame) {
        List<FrameRecord> frames = new ArrayList<>();
        Deque<FrameRecord> recent = history.get(frame.getChannelId());
        if (recent != null) {
            frames.addAll(recent);
        }
        frames.add(frame);
        return frames;
    }

    /** Keeps a client frame for the echo check within the byte and channel limits. */
    private synchronized void remember(FrameRecord frame) {
        if (!"c2s".equals(frame.getDirection()) || frame.getPayload() == null) {
            return;
        }
        Deque<FrameRecord> recent = history.get(frame.getChannelId());
        if (recent == null) {
            recent = new ArrayDeque<>();
            history.put(frame.getChannelId(), recent);
        }
        recent.addLast(frame);
        historyBytes += frameSize(frame);
        while (recent.size() > HISTORY_SIZE) {
            historyBytes -= frameSize(recent.removeFirst());
        }
        while (historyBytes > HISTORY_MAX_BYTES && !history.isEmpty()) {
            Integer oldestChannel = history.keySet().iterator().next();
            Deque<FrameRecord> oldest = history.get(oldestChannel);
            if (oldest == null || oldest.isEmpty()) {
                history.remove(oldestChannel);
                continue;
            }
            historyBytes -= frameSize(oldest.removeFirst());
            if (oldest.isEmpty()) {
                history.remove(oldestChannel);
            }
        }
        while (history.size() > HISTORY_MAX_CHANNELS) {
            Integer oldestChannel = history.keySet().iterator().next();
            Deque<FrameRecord> removed = history.remove(oldestChannel);
            if (removed != null) {
                for (FrameRecord record : removed) {
                    historyBytes -= frameSize(record);
                }
            }
        }
        if (historyBytes < 0) {
            historyBytes = 0L;
        }
    }

    private static long frameSize(FrameRecord frame) {
        String payload = frame.getPayload();
        return 64L + (payload == null ? 0L : payload.length() * 2L);
    }
}
