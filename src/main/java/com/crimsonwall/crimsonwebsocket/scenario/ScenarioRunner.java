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
package com.crimsonwall.crimsonwebsocket.scenario;

import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.active.ActiveWsClient;
import com.crimsonwall.crimsonwebsocket.active.AuthorizationReplayResult;
import com.crimsonwall.crimsonwebsocket.active.AuthReplayChecker;
import com.crimsonwall.crimsonwebsocket.active.ConnectionOutcome;
import com.crimsonwall.crimsonwebsocket.active.CswshChecker;
import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import com.crimsonwall.crimsonwebsocket.active.HandshakeMatrixRow;
import com.crimsonwall.crimsonwebsocket.active.RoleMatrixChecker;
import com.crimsonwall.crimsonwebsocket.active.SafetyGate;
import com.crimsonwall.crimsonwebsocket.active.TransportChecker;
import com.crimsonwall.crimsonwebsocket.core.FindingSink;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzEngine;
import com.crimsonwall.crimsonwebsocket.fuzz.MutationFuzzEngine;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzResult;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzVerdict;
import com.crimsonwall.crimsonwebsocket.model.Confidence;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.SecretMask;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import com.crimsonwall.crimsonwebsocket.mutation.MutationMode;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Sequences one scenario run: baseline session, checks, and fuzz sets.
 *
 * <p>A scenario establishes a baseline session, then runs the checks and fuzz sets the caller
 * selected in {@link ScenarioOptions}. Every finding goes through the {@link FindingSink}
 * before the run returns.
 */
public final class ScenarioRunner {

    private static final Logger LOGGER = LogManager.getLogger(ScenarioRunner.class);

    private final ActiveWsClient client;
    private final FindingSink sink;

    /**
     * Creates a runner.
     *
     * @param client the active client used for every connection the scenario opens
     * @param sink the sink every finding is sent to
     */
    public ScenarioRunner(ActiveWsClient client, FindingSink sink) {
        this.client = client;
        this.sink = sink;
    }

    // Gets each fuzz result at once. A stopped run then keeps its partial results.
    private Consumer<FuzzResult> resultListener = result -> {};

    /** Sets a listener that gets each fuzz result when it is ready. */
    public ScenarioRunner onFuzzResult(Consumer<FuzzResult> listener) {
        this.resultListener = listener == null ? result -> {} : listener;
        return this;
    }

    /**
     * Runs one scenario.
     *
     * @param baseline a handshake context built from the captured session
     * @param channelId channel id the baseline was captured on, or -1 when unknown
     * @param profile the profile that supplies payload sets and oracle settings
     * @param options which checks and fuzz sets to run
     * @return the findings and fuzz results from this run
     */
    public ScenarioResult run(
            HandshakeContext baseline, int channelId, Profile profile, ScenarioOptions options) {
        long startedAt = System.currentTimeMillis();
        // Refuse attacks in Safe mode and out-of-scope targets in Protected mode before any I/O.
        new SafetyGate().check(baseline);
        // Each run has a control, so a mode or session change can stop it.
        ScanControl stop =
                options.getScanControl() != null ? options.getScanControl() : new ScanControl();
        stop.checkpoint();
        List<Finding> findings = new ArrayList<>();
        // Send each finding to the sink at once. A stop or a failure then keeps it.
        Consumer<Finding> publish =
                finding -> {
                    Finding withTarget =
                            finding.getUri() == null && baseline.getUri() != null
                                    ? finding.withTarget(
                                            baseline.getUri().toString(),
                                            baseline.getHeaders(),
                                            baseline.getOrigin())
                                    : finding;
                    Finding masked = SecretMask.maskFinding(withTarget);
                    findings.add(masked);
                    sink.add(masked);
                };
        List<String> warnings = new ArrayList<>();
        List<HandshakeMatrixRow> matrixRows = new ArrayList<>();
        List<AuthorizationReplayResult> authReplayResults = new ArrayList<>();

        boolean needsBaseline =
                options.isRunCswsh() || options.isRunAuthReplay();
        boolean baselineAccepted = true;
        ConnectionOutcome control = null;
        if (needsBaseline) {
            control = client.attempt(baseline);
            baselineAccepted = control.isAccepted();
            if (!baselineAccepted) {
                warnings.add(
                        "Baseline handshake failed ("
                                + control.describe()
                                + "); active checks are inconclusive.");
            }
        }
        if (options.isRunCswsh()) {
            CswshChecker checker = new CswshChecker(client);
            List<HandshakeMatrixRow> rows = checker.runMatrix(baseline, channelId, control);
            control = null;
            matrixRows.addAll(rows);
            for (HandshakeMatrixRow row : rows) {
                if (row.getFinding() != null) {
                    publish.accept(row.getFinding());
                }
            }
        }
        if (control != null) {
            control.close();
            control = null;
        }
        stop.checkpoint();
        if (options.isRunTransport()) {
            TransportChecker transport = new TransportChecker(client);
            transport
                    .check(baseline, channelId, options.isSensitiveDataExpected())
                    .ifPresent(publish);
            warnings.addAll(transport.getWarnings());
        }
        stop.checkpoint();
        if (options.isRunAuthReplay()) {
            if (!baselineAccepted) {
                warnings.add("Authorization replay skipped: the baseline handshake failed.");
            } else {
                String foreign = options.getForeignCredentialValue();
                boolean hasForeign = foreign != null && !foreign.isEmpty();
                boolean hasRoles = !options.getRoleCredentials().isEmpty();
                if (hasForeign || !hasRoles) {
                    AuthReplayChecker.ReplayReport report =
                            new AuthReplayChecker(
                                            client,
                                            options.getReplyTimeout(),
                                            options.isChangeIds(),
                                            options.isAllowWriteReplay())
                                    .withCheckpoint(stop::checkpoint)
                                    .checkForeignDetailed(
                                            baseline,
                                            channelId,
                                            options.getCredentialHeader(),
                                            foreign,
                                            options.getFrames());
                    authReplayResults.addAll(report.getResults());
                    report.getFinding().ifPresent(publish);
                    warnings.addAll(report.getWarnings());
                }
                if (hasRoles) {
                    RoleMatrixChecker.Report report =
                            new RoleMatrixChecker(
                                            client,
                                            options.getReplyTimeout(),
                                            options.isChangeIds(),
                                            options.isAllowWriteReplay())
                                    .withCheckpoint(stop::checkpoint)
                                    .run(
                                            baseline,
                                            channelId,
                                            options.getRoleCredentials(),
                                            options.getFrames());
                    authReplayResults.addAll(report.getResults());
                    report.getFindings().forEach(publish);
                    warnings.addAll(report.getWarnings());
                }
            }
        }

        stop.checkpoint();
        FuzzRunResults fuzzRun =
                runFuzzSets(
                        baseline,
                        profile,
                        options,
                        warnings,
                        stop,
                        result -> {
                            resultListener.accept(result);
                            fuzzFindings(List.of(result), channelId).forEach(publish);
                        });
        List<FuzzResult> fuzzResults = fuzzRun.results;
        ScanCoverage coverage = buildCoverage(
                startedAt,
                channelId,
                options,
                baselineAccepted,
                findings.size(),
                fuzzRun,
                warnings.size(),
                matrixRows.size(),
                authReplayResults.size());
        return new ScenarioResult(
                findings,
                fuzzResults,
                warnings,
                matrixRows,
                authReplayResults,
                coverage);
    }

    private static ScanCoverage buildCoverage(
            long startedAt,
            int channelId,
            ScenarioOptions options,
            boolean baselineAccepted,
            int findingCount,
            FuzzRunResults fuzzRun,
            int warningCount,
            int matrixRowCount,
            int authReplayRowCount) {
        ScanCoverage.Builder coverage =
                ScanCoverage.builder()
                        .durationMs(System.currentTimeMillis() - startedAt)
                        .channel(channelId)
                        .framesAvailable(options.getFrames().size())
                        .findings(findingCount)
                        .warnings(warningCount)
                        .matrixRows(matrixRowCount)
                        .authReplayRows(authReplayRowCount)
                        .fuzzPayloads(fuzzRun.results.size())
                        .fuzzInteresting(
                                (int)
                                        fuzzRun.results.stream()
                                                .filter(FuzzResult::isInteresting)
                                                .count())
                        .fuzzSkipped(fuzzRun.skipped);
        if (options.isRunCswsh()) {
            coverage.check("cswsh-matrix");
        }
        if (options.isRunTransport()) {
            coverage.check("transport");
        }
        if (options.isRunAuthReplay() && baselineAccepted) {
            coverage.check("authz-replay");
            if (!options.getRoleCredentials().isEmpty()) {
                coverage.check("authz-role-matrix");
            }
        }
        if (options.getFuzzTemplate() != null
                && options.getFuzzTarget() != null
                && !options.getPayloadSets().isEmpty()) {
            coverage.check("fuzz");
            coverage.target(
                    options.getFuzzTarget().getMode()
                            + ":"
                            + options.getFuzzTarget().getExpression());
            for (String setName : options.getPayloadSets()) {
                coverage.payloadSet(setName);
            }
        }
        if (options.isMutationFuzzing() && options.getFuzzTemplate() != null) {
            coverage.check("mutation-fuzz");
            String mutationPath =
                    options.getFuzzTarget() != null
                                    && options.getFuzzTarget().getMode()
                                            == com.crimsonwall.crimsonwebsocket.fuzz.FuzzTarget.Mode
                                                    .JSON_PATH
                            ? options.getFuzzTarget().getExpression()
                            : "auto";
            coverage.target("mutation:" + mutationPath);
        }
        return coverage.build();
    }

    private static final class FuzzRunResults {
        final List<FuzzResult> results = new ArrayList<>();
        int skipped;
    }

    private FuzzRunResults runFuzzSets(
            HandshakeContext baseline,
            Profile profile,
            ScenarioOptions options,
            List<String> warnings,
            ScanControl control,
            Consumer<FuzzResult> onResult) {
        FuzzRunResults out = new FuzzRunResults();
        if (options.getFuzzTemplate() == null) {
            return out;
        }
        boolean hasPayloadFuzz =
                options.getFuzzTarget() != null && !options.getPayloadSets().isEmpty();
        if (hasPayloadFuzz) {
            FuzzEngine engine =
                    new FuzzEngine(
                            profile,
                            options.getReplyTimeout(),
                            options.getSetupMacro(),
                            options.getOastCallback(),
                            control);
            engine.setResultListener(onResult);
            for (String setName : options.getPayloadSets()) {
                try {
                    out.results.addAll(
                            engine.runWithFactory(
                                    () -> client.connect(baseline),
                                    options.getFuzzTemplate(),
                                    options.getFuzzTarget(),
                                    setName,
                                    options.getConsentGate()));
                    out.skipped += engine.getLastSkipped();
                    warnings.addAll(engine.getLastWarnings());
                } catch (IllegalStateException e) {
                    LOGGER.warn("fuzz session could not be opened: {}", e.getMessage());
                    warnings.add(
                            "Fuzz set '"
                                    + setName
                                    + "' could not open a session: "
                                    + e.getMessage());
                    out.skipped += profile.getPayloadSet(setName).size();
                    break;
                }
            }
        }
        if (options.isMutationFuzzing()) {
            String path =
                    options.getFuzzTarget() != null
                                    && options.getFuzzTarget().getMode()
                                            == com.crimsonwall.crimsonwebsocket.fuzz.FuzzTarget.Mode
                                                    .JSON_PATH
                            ? options.getFuzzTarget().getExpression()
                            : "";
            MutationFuzzEngine mutationEngine =
                    new MutationFuzzEngine(
                            profile,
                            options.getReplyTimeout(),
                            options.getSetupMacro(),
                            control);
            mutationEngine.setResultListener(onResult);
            try {
                out.results.addAll(
                        mutationEngine.runWithFactory(
                                () -> client.connect(baseline),
                                options.getFuzzTemplate(),
                                path,
                                java.util.Arrays.asList(MutationMode.values())));
                out.skipped += mutationEngine.getLastSkipped();
                warnings.addAll(mutationEngine.getLastWarnings());
            } catch (IllegalStateException e) {
                LOGGER.warn("mutation fuzz session could not be opened: {}", e.getMessage());
                warnings.add(
                        "Structural mutation fuzz could not open a session: "
                                + e.getMessage());
                out.skipped += MutationMode.values().length;
            }
        }
        return out;
    }

    /** Converts interesting fuzz verdicts into findings that reach the sink. */
    static List<Finding> fuzzFindings(List<FuzzResult> results, int channelId) {
        List<Finding> findings = new ArrayList<>();
        for (FuzzResult result : results) {
            if (!result.isInteresting()) {
                continue;
            }
            Set<FuzzVerdict> signals =
                    result.getSignals().isEmpty()
                            ? Set.of(result.getVerdict())
                            : result.getSignals();
            for (FuzzVerdict verdict : signals) {
                if (verdict == FuzzVerdict.NONE || verdict == FuzzVerdict.DIFFERENTIAL) {
                    continue;
                }
                Severity severity;
                int cwe;
                int wasc;
                switch (verdict) {
                    case REFLECTED:
                        // A JSON echo is not proof of script injection.
                        severity = isJson(result.getReplyText()) ? Severity.LOW : Severity.MEDIUM;
                        cwe = 79;
                        wasc = 8;
                        break;
                    case ERROR_MATCH:
                        severity = Severity.MEDIUM;
                        cwe = 209;
                        wasc = 13;
                        break;
                    case TIMING:
                        severity = Severity.MEDIUM;
                        cwe = 400;
                        wasc = 20;
                        break;
                    case CONNECTION_CLOSED:
                        severity = Severity.LOW;
                        cwe = 20;
                        wasc = 20;
                        break;
                    case NO_REPLY:
                        severity = Severity.LOW;
                        cwe = 400;
                        wasc = 20;
                        break;
                    case DIFFERENTIAL:
                    default:
                        continue;
                }
                String checkId =
                        "fuzz-" + verdict.name().toLowerCase(Locale.ROOT).replace('_', '-');
                String evidence =
                        "payload=" + clip(result.getPayload()) + " reply=" + clip(result.getReplyText());
                findings.add(
                        Finding.builder(checkId, severity)
                                .confidence(
                                        severity == Severity.LOW && verdict == FuzzVerdict.REFLECTED
                                                ? Confidence.LOW
                                                : Confidence.MEDIUM)
                                .title("Fuzz verdict " + verdict.name() + " for payload")
                                .description(
                                        "The response oracle returned "
                                                + verdict.name()
                                                + " for a fuzzed frame. Check the payload and reply"
                                                + " before you report this issue.")
                                .channelId(channelId)
                                .evidence(evidence)
                                .attack(result.getPayload())
                                .cwe(cwe)
                                .wascId(wasc)
                                .build());
            }
        }
        return findings;
    }

    private static boolean isJson(String text) {
        if (text == null) {
            return false;
        }
        try {
            JsonText.parse(text.replace("\u001e", "").trim());
            return true;
        } catch (RuntimeException | StackOverflowError e) {
            return false;
        }
    }

    private static String clip(String text) {
        if (text == null) {
            return "";
        }
        return text.length() > 150 ? text.substring(0, 150) : text;
    }
}
