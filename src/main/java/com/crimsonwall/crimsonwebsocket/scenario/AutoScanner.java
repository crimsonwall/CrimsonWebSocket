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

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.active.AuthReplayChecker;
import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.active.ActiveWsClient;
import com.crimsonwall.crimsonwebsocket.active.AuthorizationReplayResult;
import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import com.crimsonwall.crimsonwebsocket.active.HandshakeMatrixRow;
import com.crimsonwall.crimsonwebsocket.core.FindingSink;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzResult;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzTarget;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import com.crimsonwall.crimsonwebsocket.protocol.DecodedMessage;
import com.crimsonwall.crimsonwebsocket.protocol.ProtocolDecoders;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Automatic "scan this channel" workflow.
 *
 * <p>It groups captured client frames by shape, finds scalar insertion points, replays the
 * profile payload sets against them and runs the selected active checks. No template or path is
 * required from the user.
 */
public final class AutoScanner {

    private static final int MAX_SHAPES = 5;
    private static final int MAX_FIELDS_PER_SHAPE = 8;
    private static final int MAX_PAYLOAD_SETS = 4;
    private static final int MAX_COMBINATIONS = 32;

    private AutoScanner() {}

    private static final class Candidate {
        final String shape;
        String template;
        final List<String> fields;

        Candidate(String shape, String template, List<String> fields) {
            this.shape = shape;
            this.template = template;
            this.fields = fields;
        }
    }

    /**
     * Runs an automatic scan.
     *
     * @param client active client
     * @param baseline baseline handshake
     * @param channelId channel id, or -1
     * @param profile active profile
     * @param frames captured frames for the channel
     * @param baseOptions active check flags, timeout, setup, OAST and consent
     * @param sink finding sink
     * @return aggregated scenario result
     */
    public static ScenarioResult scan(
            ActiveWsClient client,
            HandshakeContext baseline,
            int channelId,
            Profile profile,
            List<FrameRecord> frames,
            ScenarioOptions options0,
            FindingSink sink) {
        // All combinations share one control, so one stop ends the whole scan.
        ScenarioOptions baseOptions =
                options0.getScanControl() != null
                        ? options0
                        : options0.toBuilder().scanControl(new ScanControl()).build();
        List<Finding> findings = new ArrayList<>();
        List<FuzzResult> fuzzResults = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        List<HandshakeMatrixRow> matrix = new ArrayList<>();
        List<AuthorizationReplayResult> auth = new ArrayList<>();
        Set<String> seenWarnings = new LinkedHashSet<>();
        // A scan changes and sends captured frames. Without consent, use only known reads.
        List<FrameRecord> usable = new ArrayList<>();
        int skipped = 0;
        for (FrameRecord frame : frames == null ? List.<FrameRecord>of() : frames) {
            // The scan sends only client frames.
            if (frame == null || !"c2s".equals(frame.getDirection())) {
                continue;
            }
            if (baseOptions.isAllowWriteReplay()
                    || AuthReplayChecker.isReadFrame(frame.getPayload())) {
                usable.add(frame);
            } else {
                skipped++;
            }
        }
        if (skipped > 0) {
            warnings.add(
                    skipped
                            + " client frame(s) not known as a read were not used:"
                            + " allowWriteReplay consent is off.");
        }
        List<Candidate> candidates = deriveCandidates(usable);
        List<String> payloadSets = choosePayloadSets(profile, baseOptions);
        if (candidates.isEmpty()) {
            warnings.add(
                    "No JSON client frames were found for the selected channel yet. Capture"
                            + " traffic first, or use the Fuzzer with a manual template.");
        }
        if (payloadSets.isEmpty()) {
            warnings.add("The active profile has no safe payload sets to run automatically.");
        }
        int combinations = 0;
        boolean firstRun = true;
        ScenarioRunner runner = new ScenarioRunner(client, sink);
        ScanCoverage coverage = ScanCoverage.empty();
        if (candidates.isEmpty() || payloadSets.isEmpty()) {
            ScenarioOptions options =
                    baseOptions.toBuilder().clearPayloadSets().fuzzTemplate(null).fuzzTarget(null).build();
            ScenarioResult result = runner.run(baseline, channelId, profile, options);
            List<String> merged = mergeWarnings(result.getWarnings(), warnings, seenWarnings);
            return new ScenarioResult(
                    result.getFindings(),
                    result.getFuzzResults(),
                    merged,
                    result.getMatrixRows(),
                    result.getAuthReplayResults(),
                    result.getCoverage().withWarnings(merged.size()));
        }
        outer:
        for (Candidate candidate : candidates) {
            for (String field : candidate.fields) {
                for (String set : payloadSets) {
                    if (combinations >= MAX_COMBINATIONS) {
                        warnings.add(
                                "Auto scan stopped after "
                                        + MAX_COMBINATIONS
                                        + " payload/target combinations; narrow the profile or"
                                        + " use the Fuzzer for more.");
                        break outer;
                    }
                    ScenarioOptions.Builder builder =
                            baseOptions
                                    .toBuilder()
                                    .clearPayloadSets()
                                    .fuzzTemplate(candidate.template)
                                    .fuzzTarget(FuzzTarget.jsonPath(field))
                                    .addPayloadSet(set);
                    if (!firstRun) {
                        builder.runCswsh(false).runTransport(false).runAuthReplay(false);
                    }
                    ScenarioResult result;
                    try {
                        result = runner.run(baseline, channelId, profile, builder.build());
                    } catch (IllegalArgumentException e) {
                        // One bad target must not stop the other targets.
                        warnings.add("Target " + field + " skipped: " + e.getMessage());
                        continue;
                    }
                    findings.addAll(result.getFindings());
                    fuzzResults.addAll(result.getFuzzResults());
                    for (String warning : result.getWarnings()) {
                        if (seenWarnings.add(warning)) {
                            warnings.add(warning);
                        }
                    }
                    if (matrix.isEmpty()) {
                        matrix.addAll(result.getMatrixRows());
                    }
                    if (auth.isEmpty()) {
                        auth.addAll(result.getAuthReplayResults());
                    }
                    coverage = coverage.merge(result.getCoverage());
                    firstRun = false;
                    combinations++;
                }
            }
        }
        List<String> merged = new ArrayList<>();
        for (String warning : warnings) {
            if (seenWarnings.add("merged:" + warning) || merged.isEmpty()) {
                merged.add(warning);
            }
        }
        coverage =
                coverage.withChannel(channelId)
                        .withWarnings(merged.size());
        return new ScenarioResult(findings, fuzzResults, merged, matrix, auth, coverage);
    }

    private static List<String> mergeWarnings(
            List<String> first, List<String> extra, Set<String> seen) {
        List<String> out = new ArrayList<>();
        for (String warning : first) {
            if (seen.add(warning)) {
                out.add(warning);
            }
        }
        for (String warning : extra) {
            if (seen.add(warning)) {
                out.add(warning);
            }
        }
        return out;
    }

    private static List<Candidate> deriveCandidates(List<FrameRecord> frames) {
        Map<String, Candidate> candidates = new LinkedHashMap<>();
        if (frames == null) {
            return List.of();
        }
        for (FrameRecord frame : frames) {
            if (frame == null
                    || !"c2s".equals(frame.getDirection())
                    || frame.getPayload() == null) {
                continue;
            }
            String payload = frame.getPayload();
            String body = ProtocolDecoders.jsonPayload(payload);
            if (body == null) {
                continue;
            }
            JsonText.Node root;
            try {
                root = JsonText.parse(body.trim());
            } catch (RuntimeException e) {
                continue;
            }
            if (!root.isObject() && !root.isArray()) {
                continue;
            }
            DecodedMessage decoded = ProtocolDecoders.decode(payload);
            String protocol = decoded == null ? "json" : decoded.getProtocol();
            String shape = protocol + "|" + shapeOf(root);
            List<String> fields = new ArrayList<>();
            collectFields(root, "", fields, 0);
            List<String> limited = new ArrayList<>();
            for (String field : fields) {
                if (!field.isBlank() && !limited.contains(field)) {
                    limited.add(field);
                }
                if (limited.size() >= MAX_FIELDS_PER_SHAPE) {
                    break;
                }
            }
            Candidate existing = candidates.get(shape);
            if (existing != null) {
                if (limited.size() > existing.fields.size()) {
                    existing.template = payload;
                    existing.fields.clear();
                    existing.fields.addAll(limited);
                }
                continue;
            }
            if (!limited.isEmpty()) {
                candidates.put(shape, new Candidate(shape, payload, limited));
            }
            if (candidates.size() >= MAX_SHAPES) {
                break;
            }
        }
        return new ArrayList<>(candidates.values());
    }

    private static String shapeOf(JsonText.Node root) {
        StringBuilder shape = new StringBuilder();
        if (root.isObject()) {
            List<String> keys = new ArrayList<>();
            for (JsonText.Entry entry : root.getEntries()) {
                keys.add(entry.getKey());
            }
            keys.sort(String::compareTo);
            shape.append("{").append(String.join(",", keys)).append("}");
            for (String key : List.of("type", "op", "action", "method", "event", "command")) {
                JsonText.Node node = root.get(key);
                String value = JsonText.scalarString(node);
                if (value != null) {
                    shape.append("|").append(key).append("=").append(value);
                }
            }
        } else {
            shape.append("[]");
        }
        return shape.toString();
    }

    private static void collectFields(
            JsonText.Node node, String prefix, List<String> out, int depth) {
        if (node == null || depth > 4) {
            return;
        }
        if (node.isObject()) {
            for (JsonText.Entry entry : node.getEntries()) {
                String key = entry.getKey();
                String path = prefix.isEmpty() ? key : prefix + "." + key;
                JsonText.Node value = entry.getValue();
                if (value.isObject()) {
                    collectFields(value, path, out, depth + 1);
                } else if (value.isArray()) {
                    List<JsonText.Node> elements = value.getElements();
                    for (int i = 0; i < Math.min(elements.size(), 5); i++) {
                        JsonText.Node element = elements.get(i);
                        String indexPath = path + "[" + i + "]";
                        if (element.isObject()) {
                            collectFields(element, indexPath, out, depth + 1);
                        } else if (!element.isNull()) {
                            out.add(indexPath);
                        }
                    }
                } else if (!value.isNull()) {
                    out.add(path);
                }
            }
        } else if (node.isArray()) {
            List<JsonText.Node> elements = node.getElements();
            for (int i = 0; i < Math.min(elements.size(), 5); i++) {
                JsonText.Node element = elements.get(i);
                String path = "[" + i + "]";
                if (element.isObject()) {
                    collectFields(element, path, out, depth + 1);
                } else if (!element.isNull()) {
                    out.add(path);
                }
            }
        }
    }

    private static List<String> choosePayloadSets(Profile profile, ScenarioOptions baseOptions) {
        List<String> out = new ArrayList<>();
        Set<String> wanted = new LinkedHashSet<>(baseOptions.getPayloadSets());
        if (wanted.isEmpty()) {
            for (String name : profile.getPayloadSets().keySet()) {
                if ("oversized".equalsIgnoreCase(name)) {
                    continue;
                }
                if ("oast".equalsIgnoreCase(name)
                        && (baseOptions.getOastCallback() == null
                                || baseOptions.getOastCallback().isBlank())) {
                    continue;
                }
                if (profile.getPayloadSet(name).stream()
                        .anyMatch(p -> p.length() > 65_536)) {
                    continue;
                }
                wanted.add(name);
            }
        }
        for (String name : wanted) {
            if ("oversized".equalsIgnoreCase(name)
                    && !baseOptions.getConsentGate().isDestructiveAllowed()) {
                continue;
            }
            if (profile.getPayloadSets().containsKey(name)) {
                out.add(name);
            }
            if (out.size() >= MAX_PAYLOAD_SETS) {
                break;
            }
        }
        return out;
    }
}
