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
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Runs one injection fuzz pass over a template frame.
 *
 * <p>The engine takes a template payload, changes one field with each payload from a named
 * profile set, sends the changed frame, and asks a {@link ResponseOracle} for the signals seen.
 * The {@code oversized} set is destructive-adjacent; it needs an open {@link ConsentGate}.
 */
public final class FuzzEngine {

    private static final Logger LOGGER = LogManager.getLogger(FuzzEngine.class);

    /** Opens a new session when a timeout or close makes the old one unsafe to reuse. */
    @FunctionalInterface
    public interface SessionFactory {
        ActiveSession open() throws IOException;
    }

    /** Payload set names that count as destructive and need an open consent gate. */
    private static final String DESTRUCTIVE_SET = "oversized";

    /** Payload size in bytes that needs consent before the engine sends it. */
    private static final int MAX_SAFE_PAYLOAD_BYTES = 65_536;

    /** Number of baseline frames used to reduce timing jitter and learn changing fields. */
    private static final int BASELINE_SAMPLES = 3;

    private final Profile profile;
    private final ResponseOracle oracle;
    private final Duration replyTimeout;
    private final SetupMacro setupMacro;
    private final String oastCallback;
    private final ScanControl scanControl;
    private volatile int lastSkipped;
    private volatile List<String> lastWarnings = List.of();

    private Consumer<FuzzResult> resultListener = result -> {};

    /** Sets a listener that gets each result as soon as it is ready. */
    public void setResultListener(Consumer<FuzzResult> listener) {
        this.resultListener = listener == null ? result -> {} : listener;
    }

    /**
     * Creates a fuzz engine.
     *
     * @param profile the profile that supplies payload sets and oracle settings
     * @param replyTimeout time to wait for each reply
     */
    public FuzzEngine(Profile profile, Duration replyTimeout) {
        this(profile, replyTimeout, SetupMacro.empty(), null, null);
    }

    /**
     * Creates a fuzz engine with setup, OAST and pause/stop support.
     *
     * @param profile the profile that supplies payload sets and oracle settings
     * @param replyTimeout time to wait for each reply
     * @param setupMacro ordered setup frames run after each handshake
     * @param oastCallback callback base URL that replaces the ${OAST} placeholder
     * @param scanControl cooperative pause/stop control, or null
     */
    public FuzzEngine(
            Profile profile,
            Duration replyTimeout,
            SetupMacro setupMacro,
            String oastCallback,
            ScanControl scanControl) {
        this.profile = profile;
        this.oracle = new ResponseOracle(profile.getOracle());
        this.replyTimeout = replyTimeout;
        this.setupMacro = setupMacro == null ? SetupMacro.empty() : setupMacro;
        this.oastCallback = oastCallback;
        this.scanControl = scanControl;
    }

    /** Returns the number of payloads skipped because no session could be reopened. */
    public int getLastSkipped() {
        return lastSkipped;
    }

    /** Returns warnings from the last run. */
    public List<String> getLastWarnings() {
        return List.copyOf(lastWarnings);
    }

    private static final class Baseline {
        final List<Reply> samples;
        final Reply median;

        Baseline(List<Reply> samples, Reply median) {
            this.samples = samples;
            this.median = median;
        }
    }

    private static final class SessionOpen {
        final ActiveSession session;
        final Map<String, String> variables;

        SessionOpen(ActiveSession session, Map<String, String> variables) {
            this.session = session;
            this.variables = variables;
        }
    }

    /**
     * Runs one fuzz pass on an existing session. If the session closes or a reply times out,
     * the run stops and reports the remaining payloads as skipped.
     *
     * @param session the open session to send frames on
     * @param template the template frame payload
     * @param target the field to change
     * @param payloadSetName the profile payload set to use
     * @param gate the consent gate, checked only for a destructive payload set
     * @return one result per payload that was sent
     * @throws IllegalStateException when the set is destructive and the gate is closed
     */
    public List<FuzzResult> run(
            ActiveSession session,
            String template,
            FuzzTarget target,
            String payloadSetName,
            ConsentGate gate) {
        boolean[] first = {true};
        SessionFactory factory =
                () -> {
                    if (first[0]) {
                        first[0] = false;
                        return session;
                    }
                    throw new IOException("no session factory to reconnect");
                };
        return runInternal(factory, template, target, payloadSetName, gate, false);
    }

    /**
     * Runs one fuzz pass and reconnects through the factory after a close or timeout.
     *
     * @param factory opens a fresh session, including the first session
     * @param template the template frame payload
     * @param target the field to change
     * @param payloadSetName the profile payload set to use
     * @param gate the consent gate, checked only for a destructive payload set
     * @return one result per payload that was sent
     * @throws IllegalStateException when the set is destructive and the gate is closed
     */
    public List<FuzzResult> runWithFactory(
            SessionFactory factory,
            String template,
            FuzzTarget target,
            String payloadSetName,
            ConsentGate gate) {
        return runInternal(factory, template, target, payloadSetName, gate, true);
    }

    private List<FuzzResult> runInternal(
            SessionFactory factory,
            String template,
            FuzzTarget target,
            String payloadSetName,
            ConsentGate gate,
            boolean closeInitialSession) {
        lastSkipped = 0;
        listWarnings = new ArrayList<>();
        if (!profile.getPayloadSets().containsKey(payloadSetName)) {
            throw new IllegalArgumentException("unknown payload set: " + payloadSetName);
        }
        List<String> payloads = profile.getPayloadSet(payloadSetName);
        boolean destructive =
                DESTRUCTIVE_SET.equalsIgnoreCase(payloadSetName)
                        || payloads.stream()
                                .anyMatch(
                                        p ->
                                                p.getBytes(java.nio.charset.StandardCharsets.UTF_8)
                                                                .length
                                                        > MAX_SAFE_PAYLOAD_BYTES);
        if (destructive) {
            gate.requireConsent("fuzz-oversized-set");
        }
        if (payloads.isEmpty()) {
            validateTarget(template, target, "CW-VALIDATE");
            lastWarnings = List.copyOf(listWarnings);
            return List.of();
        }
        // Test the target once before touching the session, so a wrong path is a clear error.
        validateTarget(template, target, payloads.get(0));
        if (factory == null) {
            throw new IllegalStateException("fuzz run needs an open session");
        }
        checkControl();
        SessionOpen start;
        try {
            start = openSession(factory);
        } catch (IOException e) {
            throw new IllegalStateException("fuzz run could not open a session: " + e.getMessage(), e);
        }
        ActiveSession current = start.session;
        if (current == null) {
            throw new IllegalStateException("fuzz run needs an open session");
        }
        Map<String, String> variables = new LinkedHashMap<>(start.variables);
        String currentTemplate = SetupMacro.applyVariables(template, variables);
        ActiveSession initial = current;
        List<FuzzResult> results = new ArrayList<>();
        try {
            Baseline baseline = measureBaseline(current, currentTemplate);
            if (baselineBroken(baseline, payloadSetName, listWarnings)) {
                lastSkipped = payloads.size();
                return List.of();
            }
            warnBaselineError(baseline, payloadSetName, listWarnings);
            int index = 0;
            while (index < payloads.size()) {
                checkControl();
                String payload = expandPayload(payloads.get(index));
                if (!current.isOpen()) {
                    SessionOpen reopened = reconnect(factory, payloadSetName);
                    if (reopened == null) {
                        lastSkipped = payloads.size() - index;
                        listWarnings.add(
                                "Fuzz set '"
                                        + payloadSetName
                                        + "' skipped "
                                        + lastSkipped
                                        + " payload(s): the session could not be reopened.");
                        break;
                    }
                    current = reopened.session;
                    variables = new LinkedHashMap<>(reopened.variables);
                    currentTemplate = SetupMacro.applyVariables(template, variables);
                    baseline = measureBaseline(current, currentTemplate);
                    if (baselineBroken(baseline, payloadSetName, listWarnings)) {
                        lastSkipped = payloads.size() - index;
                        break;
                    }
                    warnBaselineError(baseline, payloadSetName, listWarnings);
                }
                String frame = target.apply(currentTemplate, payload);
                Reply reply = current.sendTextAndWait(frame, replyTimeout);
                Set<FuzzVerdict> signals =
                        new LinkedHashSet<>(
                                oracle.evaluateSignals(payload, baseline.samples, reply));
                boolean needsReconnect = reply.isTimedOut() || reply.isClosed() || !current.isOpen();
                if (signals.contains(FuzzVerdict.TIMING) && !needsReconnect) {
                    // Repeat the delay with a changed time value when the payload has a number.
                    String confirmPayload = timingConfirmationPayload(payload);
                    try {
                        String confirmFrame = target.apply(currentTemplate, confirmPayload);
                        Reply confirmation =
                                current.sendTextAndWait(confirmFrame, replyTimeout);
                        Set<FuzzVerdict> confirmationSignals =
                                oracle.evaluateSignals(
                                        confirmPayload, baseline.samples, confirmation);
                        if (!confirmationSignals.contains(FuzzVerdict.TIMING)
                                || confirmation.isTimedOut()
                                || confirmation.isClosed()) {
                            signals.remove(FuzzVerdict.TIMING);
                        }
                        if (confirmation.isTimedOut()
                                || confirmation.isClosed()
                                || !current.isOpen()) {
                            needsReconnect = true;
                        }
                    } catch (IllegalArgumentException e) {
                        signals.remove(FuzzVerdict.TIMING);
                    }
                }
                if (signals.isEmpty()) {
                    signals.add(FuzzVerdict.NONE);
                }
                FuzzVerdict primary = ResponseOracle.primary(signals);
                results.add(
                        new FuzzResult(
                                payload,
                                primary,
                                signals,
                                reply.getText(),
                                reply.getElapsedMs(),
                                baseline.median.getText()));
                resultListener.accept(results.get(results.size() - 1));
                index++;
                if (needsReconnect && index < payloads.size()) {
                    current.close();
                    checkControl();
                    SessionOpen reopened = reconnect(factory, payloadSetName);
                    if (reopened == null) {
                        lastSkipped = payloads.size() - index;
                        listWarnings.add(
                                "Fuzz set '"
                                        + payloadSetName
                                        + "' skipped "
                                        + lastSkipped
                                        + " payload(s): the session could not be reopened.");
                        break;
                    }
                    current = reopened.session;
                    variables = new LinkedHashMap<>(reopened.variables);
                    currentTemplate = SetupMacro.applyVariables(template, variables);
                    baseline = measureBaseline(current, currentTemplate);
                    if (baselineBroken(baseline, payloadSetName, listWarnings)) {
                        lastSkipped = payloads.size() - index;
                        break;
                    }
                    warnBaselineError(baseline, payloadSetName, listWarnings);
                }
            }
        } finally {
            if (closeInitialSession || current != initial) {
                try {
                    current.close();
                } catch (RuntimeException e) {
                    LOGGER.debug("Cannot close fuzz session", e);
                }
            }
            lastWarnings = List.copyOf(listWarnings);
        }
        return results;
    }

    private List<String> listWarnings = new ArrayList<>();

    private SessionOpen openSession(SessionFactory factory) throws IOException {
        ActiveSession session = factory.open();
        if (session == null) {
            return new SessionOpen(null, Map.of());
        }
        Map<String, String> variables = Map.of();
        if (!setupMacro.isEmpty()) {
            try {
                variables = setupMacro.execute(session, replyTimeout);
            } catch (RuntimeException e) {
                LOGGER.debug("setup macro failed: {}", e.getMessage());
                listWarnings.add("Setup macro failed: " + e.getMessage());
            }
        }
        return new SessionOpen(session, variables);
    }

    private SessionOpen reconnect(SessionFactory factory, String payloadSetName) {
        try {
            return openSession(factory);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug("fuzz session could not be reopened: {}", e.getMessage());
            return null;
        }
    }

    private void checkControl() {
        if (scanControl != null) {
            scanControl.checkpoint();
        }
    }

    /** Expands placeholders for OAST callbacks and generated oversized payloads. */
    String expandPayload(String payload) {
        if (payload == null) {
            return "";
        }
        String expanded = payload;
        if (expanded.contains("${OAST}")) {
            String callback =
                    oastCallback == null || oastCallback.isBlank()
                            ? "http://oast.invalid/CW-OAST"
                            : oastCallback.trim();
            expanded = expanded.replace("${OAST}", callback);
        }
        Matcher generator = OVERSIZED_GENERATOR.matcher(expanded);
        if (generator.matches()) {
            int size = Math.min(10_000_000, Math.max(1, Integer.parseInt(generator.group(1))));
            String prefix = "CW-OVERSIZED-";
            if (size <= prefix.length()) {
                return prefix.substring(0, size);
            }
            StringBuilder out = new StringBuilder(size).append(prefix);
            while (out.length() < size) {
                out.append('A');
            }
            return out.substring(0, size);
        }
        return expanded;
    }

    private static final Pattern OVERSIZED_GENERATOR = Pattern.compile("CW-OVERSIZED-(\\d{1,8})");

    private static void validateTarget(String template, FuzzTarget target, String samplePayload) {
        if (template == null || target == null) {
            throw new IllegalArgumentException("fuzz run needs a template and a target");
        }
        try {
            target.apply(template, samplePayload);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                    "fuzz target does not match the template: " + e.getMessage(), e);
        }
    }

    private boolean baselineBroken(Baseline baseline, String payloadSetName, List<String> warnings) {
        if (baseline == null || baseline.median == null) {
            warnings.add("Fuzz set '" + payloadSetName + "' skipped: baseline is missing.");
            return true;
        }
        if (baseline.median.isTimedOut() || baseline.median.isClosed()) {
            warnings.add(
                    "Fuzz set '"
                            + payloadSetName
                            + "' skipped: the baseline template "
                            + (baseline.median.isTimedOut() ? "timed out" : "closed the connection")
                            + ".");
            return true;
        }
        return false;
    }

    private void warnBaselineError(Baseline baseline, String payloadSetName, List<String> warnings) {
        if (baseline == null || baseline.median == null || baseline.median.getText() == null) {
            return;
        }
        String lower = baseline.median.getText().toLowerCase(java.util.Locale.ROOT);
        for (String marker : profile.getOracle().getErrorStrings()) {
            if (marker != null
                    && !marker.isBlank()
                    && lower.contains(marker.toLowerCase(java.util.Locale.ROOT))) {
                warnings.add(
                        "Fuzz set '"
                                + payloadSetName
                                + "' baseline reply contains the error marker '"
                                + marker
                                + "'; results may be inconclusive.");
                return;
            }
        }
    }

    /** Returns a variant of a payload with its last numeric value changed for timing checks. */
    static String timingConfirmationPayload(String payload) {
        if (payload == null) {
            return "";
        }
        java.util.regex.Matcher matcher =
                java.util.regex.Pattern.compile("\\d+").matcher(payload);
        int start = -1;
        int end = -1;
        String digits = null;
        while (matcher.find()) {
            start = matcher.start();
            end = matcher.end();
            digits = matcher.group();
        }
        if (start < 0 || digits == null || digits.length() > 6) {
            return payload;
        }
        try {
            long value = Long.parseLong(digits);
            long next = value <= 0 ? 2 : value + 2;
            return payload.substring(0, start) + next + payload.substring(end);
        } catch (NumberFormatException e) {
            return payload;
        }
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
