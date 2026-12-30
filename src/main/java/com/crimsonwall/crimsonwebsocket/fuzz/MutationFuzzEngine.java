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
package com.crimsonwall.crimsonwebsocket.fuzz;

import com.crimsonwall.crimsonwebsocket.active.ActiveSession;
import com.crimsonwall.crimsonwebsocket.active.Reply;
import com.crimsonwall.crimsonwebsocket.mutation.MutationEngine;
import com.crimsonwall.crimsonwebsocket.mutation.MutationMode;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import com.crimsonwall.crimsonwebsocket.scenario.ScanControl;
import com.crimsonwall.crimsonwebsocket.scenario.SetupMacro;
import java.io.IOException;
import java.time.Duration;
import java.util.function.Consumer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Runs structural mutations of one template frame and compares each reply with the baseline
 * using {@link ResponseOracle}. It uses the same session/reconnect policy as the payload fuzzer.
 */
public final class MutationFuzzEngine {

    private static final Logger LOGGER = LogManager.getLogger(MutationFuzzEngine.class);
    private static final int BASELINE_SAMPLES = 3;

    private static final class Baseline {
        final List<Reply> samples;
        final Reply median;

        Baseline(List<Reply> samples, Reply median) {
            this.samples = samples;
            this.median = median;
        }
    }

    private final Profile profile;
    private final ResponseOracle oracle;
    private final Duration replyTimeout;
    private final SetupMacro setupMacro;
    private final ScanControl scanControl;
    private volatile int lastSkipped;
    private volatile List<String> lastWarnings = List.of();

    private Consumer<FuzzResult> resultListener = result -> {};

    /** Sets a listener that gets each result as soon as it is ready. */
    public void setResultListener(Consumer<FuzzResult> listener) {
        this.resultListener = listener == null ? result -> {} : listener;
    }

    /**
     * Creates a mutation fuzz engine.
     *
     * @param profile profile that supplies oracle settings
     * @param replyTimeout reply timeout per frame
     * @param setupMacro setup macro run after each handshake
     * @param scanControl cooperative pause/stop control, or null
     */
    public MutationFuzzEngine(
            Profile profile,
            Duration replyTimeout,
            SetupMacro setupMacro,
            ScanControl scanControl) {
        this.profile = profile;
        this.oracle = new ResponseOracle(profile.getOracle());
        this.replyTimeout = replyTimeout == null ? Duration.ofSeconds(5) : replyTimeout;
        this.setupMacro = setupMacro == null ? SetupMacro.empty() : setupMacro;
        this.scanControl = scanControl;
    }

    public int getLastSkipped() {
        return lastSkipped;
    }

    public List<String> getLastWarnings() {
        return List.copyOf(lastWarnings);
    }

    /**
     * Runs every structural mutation mode on one template using a fresh-session factory.
     *
     * @param factory opens a fresh session, including the first session
     * @param template template frame payload
     * @param path JSON path, or blank to auto-select the first non-control scalar field
     * @param modes mutation modes to run
     * @return one fuzz result for each mutation that could be applied and sent
     */
    public List<FuzzResult> runWithFactory(
            FuzzEngine.SessionFactory factory,
            String template,
            String path,
            List<MutationMode> modes) {
        lastSkipped = 0;
        List<String> warnings = new ArrayList<>();
        Map<String, MutationMode> frames = new LinkedHashMap<>();
        List<MutationMode> wanted =
                modes == null || modes.isEmpty()
                        ? List.of(MutationMode.values())
                        : modes;
        for (MutationMode mode : wanted) {
            String mutated = MutationEngine.mutate(template, path, mode);
            if (mutated != null && !mutated.equals(template)) {
                frames.putIfAbsent(mutated, mode);
            }
        }
        if (frames.isEmpty()) {
            warnings.add("Structural mutation skipped: no JSON field could be mutated.");
            lastWarnings = List.copyOf(warnings);
            return List.of();
        }
        if (factory == null) {
            throw new IllegalStateException("mutation fuzz run needs an open session");
        }
        checkControl();
        ActiveSession current;
        Map<String, String> variables;
        try {
            current = factory.open();
            if (current == null) {
                throw new IllegalStateException("mutation fuzz run needs an open session");
            }
            variables = runSetup(current, warnings);
        } catch (IOException e) {
            throw new IllegalStateException(
                    "mutation fuzz run could not open a session: " + e.getMessage(), e);
        }
        String currentTemplate = SetupMacro.applyVariables(template, variables);
        Map<String, MutationMode> currentMutations = new LinkedHashMap<>();
        for (String frame : frames.keySet()) {
            MutationMode mode = frames.get(frame);
            String mutated = MutationEngine.mutate(currentTemplate, path, mode);
            if (mutated != null) {
                currentMutations.putIfAbsent(mutated, mode);
            }
        }
        List<FuzzResult> results = new ArrayList<>();
        try {
            Baseline baseline = measureBaseline(current, currentTemplate);
            if (baselineBroken(baseline, warnings)) {
                lastSkipped = currentMutations.size();
                return List.of();
            }
            int index = 0;
            List<String> payloads = new ArrayList<>(currentMutations.keySet());
            while (index < payloads.size()) {
                checkControl();
                if (!current.isOpen()) {
                    try {
                        current.close();
                    } catch (RuntimeException e) {
                        LOGGER.debug("Cannot close closed mutation fuzz session", e);
                    }
                    ActiveSession reopened = reopen(factory, warnings, payloads.size() - index);
                    if (reopened == null) {
                        lastSkipped = payloads.size() - index;
                        break;
                    }
                    current = reopened;
                    variables = runSetup(current, warnings);
                    currentTemplate = SetupMacro.applyVariables(template, variables);
                    baseline = measureBaseline(current, currentTemplate);
                    if (baselineBroken(baseline, warnings)) {
                        lastSkipped = payloads.size() - index;
                        break;
                    }
                    currentMutations = rebuildMutations(currentTemplate, path, wanted);
                    payloads = new ArrayList<>(currentMutations.keySet());
                    if (payloads.isEmpty()) {
                        warnings.add(
                                "Structural mutation skipped after reconnect: no JSON field could be mutated.");
                        break;
                    }
                    index = Math.min(index, payloads.size());
                }
                if (index >= payloads.size()) {
                    break;
                }
                String frame = payloads.get(index);
                Reply reply = current.sendTextAndWait(frame, replyTimeout);
                Set<FuzzVerdict> signals =
                        new LinkedHashSet<>(
                                oracle.evaluateSignals(
                                        frame, baseline.samples, reply));
                if (signals.isEmpty()) {
                    signals.add(FuzzVerdict.NONE);
                }
                results.add(
                        new FuzzResult(
                                frame,
                                ResponseOracle.primary(signals),
                                signals,
                                reply.getText(),
                                reply.getElapsedMs(),
                                baseline.median.getText()));
                resultListener.accept(results.get(results.size() - 1));
                index++;
                if ((reply.isTimedOut() || reply.isClosed() || !current.isOpen())
                        && index < payloads.size()) {
                    current.close();
                    checkControl();
                    ActiveSession next = reopen(factory, warnings, payloads.size() - index);
                    if (next == null) {
                        lastSkipped = payloads.size() - index;
                        break;
                    }
                    current = next;
                    variables = runSetup(current, warnings);
                    currentTemplate = SetupMacro.applyVariables(template, variables);
                    baseline = measureBaseline(current, currentTemplate);
                    if (baselineBroken(baseline, warnings)) {
                        lastSkipped = payloads.size() - index;
                        break;
                    }
                    currentMutations = rebuildMutations(currentTemplate, path, wanted);
                    payloads = new ArrayList<>(currentMutations.keySet());
                    if (payloads.isEmpty()) {
                        warnings.add(
                                "Structural mutation skipped after reconnect: no JSON field could be mutated.");
                        break;
                    }
                    index = Math.min(index, payloads.size());
                }
            }
        } finally {
            try {
                current.close();
            } catch (RuntimeException e) {
                LOGGER.debug("Cannot close mutation fuzz session", e);
            }
            lastWarnings = List.copyOf(warnings);
        }
        return results;
    }

    private static Map<String, MutationMode> rebuildMutations(
            String template, String path, List<MutationMode> wanted) {
        Map<String, MutationMode> out = new LinkedHashMap<>();
        for (MutationMode mode : wanted) {
            String mutated = MutationEngine.mutate(template, path, mode);
            if (mutated != null && !mutated.equals(template)) {
                out.putIfAbsent(mutated, mode);
            }
        }
        return out;
    }

    private ActiveSession factoryOpen(FuzzEngine.SessionFactory factory) {
        try {
            return factory.open();
        } catch (IOException | RuntimeException e) {
            LOGGER.debug("mutation fuzz session could not be reopened: {}", e.getMessage());
            return null;
        }
    }

    private Map<String, String> runSetup(ActiveSession session, List<String> warnings) {
        Map<String, String> variables = new LinkedHashMap<>();
        if (!setupMacro.isEmpty()) {
            try {
                variables = setupMacro.execute(session, replyTimeout);
            } catch (RuntimeException e) {
                warnings.add("Setup macro failed: " + e.getMessage());
            }
        }
        return variables;
    }

    private ActiveSession reopen(
            FuzzEngine.SessionFactory factory, List<String> warnings, int remaining) {
        ActiveSession session = factoryOpen(factory);
        if (session == null) {
            warnings.add(
                    "Mutation fuzz skipped "
                            + remaining
                            + " mutation(s): the session could not be reopened.");
        }
        return session;
    }

    private void checkControl() {
        if (scanControl != null) {
            scanControl.checkpoint();
        }
    }

    private boolean baselineBroken(Baseline baseline, List<String> warnings) {
        if (baseline == null || baseline.median == null) {
            warnings.add("Structural mutation skipped: baseline is missing.");
            return true;
        }
        if (baseline.median.isTimedOut() || baseline.median.isClosed()) {
            warnings.add(
                    "Structural mutation skipped: the baseline template "
                            + (baseline.median.isTimedOut()
                                    ? "timed out"
                                    : "closed the connection")
                            + ".");
            return true;
        }
        return false;
    }

    private Baseline measureBaseline(ActiveSession session, String template) {
        List<Reply> samples = new ArrayList<>();
        for (int i = 0; i < BASELINE_SAMPLES; i++) {
            Reply sample = session.sendTextAndWait(template, replyTimeout);
            samples.add(sample);
            if (sample.isClosed() || sample.isTimedOut() || !session.isOpen()) {
                break;
            }
        }
        if (samples.isEmpty()) {
            samples.add(Reply.timeout(0));
        }
        List<Reply> sorted = new ArrayList<>(samples);
        sorted.sort(java.util.Comparator.comparingLong(Reply::getElapsedMs));
        return new Baseline(samples, sorted.get(sorted.size() / 2));
    }
}
