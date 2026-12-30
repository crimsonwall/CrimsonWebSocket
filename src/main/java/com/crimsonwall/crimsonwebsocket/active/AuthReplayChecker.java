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
package com.crimsonwall.crimsonwebsocket.active;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.model.Confidence;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import java.math.BigInteger;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Replays a captured session on a fresh socket to test authorization.
 *
 * <p>This checker never sends a real user's identity. The caller supplies only the credential
 * values a test needs: the captured token for the baseline, and a separate test token that
 * stands in for another user. Use a token built for testing, not a live user's token.
 */
public final class AuthReplayChecker {

    private static final List<String> WRITE_WORDS =
            List.of(
                    "set",
                    "update",
                    "create",
                    "delete",
                    "remove",
                    "add",
                    "insert",
                    "save",
                    "write",
                    "patch",
                    "put",
                    "post",
                    "send",
                    "publish",
                    "emit",
                    "submit",
                    "move",
                    "rename",
                    "execute",
                    "run",
                    "reset",
                    "clear",
                    "cancel",
                    "pay",
                    "transfer",
                    "assign",
                    "modify",
                    "edit",
                    "drop");

    private static final List<String> ACTION_KEYS =
            List.of(
                    "type",
                    "op",
                    "action",
                    "method",
                    "command",
                    "event",
                    "operation",
                    "kind",
                    "verb",
                    "cmd");

    private final ActiveWsClient client;
    private final Duration replyTimeout;
    private final boolean changeIds;
    private final boolean allowWrites;

    /**
     * Creates a checker.
     *
     * @param client the active client used to open each test connection
     */
    public AuthReplayChecker(ActiveWsClient client) {
        this(client, Duration.ofSeconds(5), true, false);
    }

    /**
     * Creates a checker with a chosen reply timeout.
     *
     * @param client the active client used to open each test connection
     * @param replyTimeout time to wait for a reply to each replayed frame
     */
    public AuthReplayChecker(ActiveWsClient client, Duration replyTimeout) {
        this(client, replyTimeout, true, false);
    }

    /**
     * Creates a checker with the full replay policy.
     *
     * @param client the active client used to open each test connection
     * @param replyTimeout time to wait for each reply
     * @param changeIds true to change object ids in the foreign user payload
     * @param allowWrites true only when the operator consented to replaying write frames
     */
    public AuthReplayChecker(
            ActiveWsClient client,
            Duration replyTimeout,
            boolean changeIds,
            boolean allowWrites) {
        this.client = client;
        this.replyTimeout = replyTimeout == null ? Duration.ofSeconds(5) : replyTimeout;
        this.changeIds = changeIds;
        this.allowWrites = allowWrites;
    }

    /** Result of one two-user replay, including per-frame statuses. */
    public static final class ReplayReport {
        private final List<AuthorizationReplayResult> results;
        private final Finding finding;
        private final List<String> warnings;

        ReplayReport(
                List<AuthorizationReplayResult> results,
                Finding finding,
                List<String> warnings) {
            this.results = List.copyOf(results);
            this.finding = finding;
            this.warnings = List.copyOf(warnings);
        }

        public List<AuthorizationReplayResult> getResults() {
            return results;
        }

        public Optional<Finding> getFinding() {
            return Optional.ofNullable(finding);
        }

        public List<String> getWarnings() {
            return warnings;
        }
    }

    /**
     * Tests whether the channel accepts a connection with no credentials at all.
     *
     * @param baseline a handshake context built from the captured session
     * @param channelId channel id the baseline was captured on, or -1 when unknown
     * @return a finding when the server accepted the connection; empty when it refused
     */
    public Optional<Finding> checkNoCredentials(HandshakeContext baseline, int channelId) {
        HandshakeContext variant = baseline.withoutCredentials();
        ConnectionOutcome outcome = client.attempt(variant);
        if (!outcome.isAccepted()) {
            return Optional.empty();
        }
        outcome.close();
        return Optional.of(
                Finding.builder("authz-replay-no-credentials", Severity.HIGH)
                        .confidence(Confidence.HIGH)
                        .title("WebSocket channel accepted a connection with no credentials")
                        .description(
                                "A fresh connection with no cookie and no token was accepted"
                                        + " by the channel. Any client can reach it without"
                                        + " signing in.")
                        .channelId(channelId)
                        .evidence("Credential headers and URL credentials: absent")
                        .cwe(306)
                        .wascId(1)
                        .uri(baseline.getUri() == null ? null : baseline.getUri().toString())
                        .requestHeaders(baseline.getHeaders())
                        .build());
    }

    /**
     * Tests whether the channel accepts a connection that carries another user's credential.
     *
     * @param baseline a handshake context built from the captured session
     * @param channelId channel id the baseline was captured on, or -1 when unknown
     * @param credentialHeader the header that carries the credential
     * @param foreignCredentialValue the test credential that stands in for another user
     * @return a finding when the foreign credential received the original user's reply
     */
    public Optional<Finding> checkForeignCredential(
            HandshakeContext baseline,
            int channelId,
            String credentialHeader,
            String foreignCredentialValue) {
        return checkForeignCredential(
                baseline, channelId, credentialHeader, foreignCredentialValue, List.of());
    }

    /**
     * Replays captured user A frames as A and as user B and compares the replies.
     *
     * @param baseline a handshake context built from the captured session
     * @param channelId channel id the baseline was captured on, or -1 when unknown
     * @param credentialHeader the header that carries the credential
     * @param foreignCredentialValue the test credential that stands in for another user
     * @param frames captured frames; client text frames are replayed
     * @return a finding when a foreign credential received the original user's reply
     */
    public Optional<Finding> checkForeignCredential(
            HandshakeContext baseline,
            int channelId,
            String credentialHeader,
            String foreignCredentialValue,
            List<FrameRecord> frames) {
        return checkForeignDetailed(
                        baseline, channelId, credentialHeader, foreignCredentialValue, frames)
                .getFinding();
    }

    /**
     * Runs the full replay and returns per-frame statuses, warnings and an optional finding.
     *
     * @param baseline a handshake context built from the captured session
     * @param channelId channel id the baseline was captured on, or -1 when unknown
     * @param credentialHeader the header that carries the credential
     * @param foreignCredentialValue the test credential that stands in for another user
     * @param frames captured frames
     * @return the detailed report
     */
    public ReplayReport checkForeignDetailed(
            HandshakeContext baseline,
            int channelId,
            String credentialHeader,
            String foreignCredentialValue,
            List<FrameRecord> frames) {
        return replay(
                baseline,
                channelId,
                credentialHeader,
                foreignCredentialValue,
                frames);
    }

    /**
     * Runs the foreign-credential authorization check.
     *
     * @param baseline a handshake context built from the captured session
     * @param channelId channel id the baseline was captured on, or -1 when unknown
     * @param credentialHeader the header that carries the credential
     * @param foreignCredentialValue the test credential that stands in for another user
     * @return a finding when the server gave the test credential the original user's data
     */
    public List<Finding> run(
            HandshakeContext baseline,
            int channelId,
            String credentialHeader,
            String foreignCredentialValue) {
        return run(baseline, channelId, credentialHeader, foreignCredentialValue, List.of());
    }

    /**
     * Runs the two-user authorization check over captured client frames.
     *
     * @param baseline a handshake context built from the captured session
     * @param channelId channel id the baseline was captured on, or -1 when unknown
     * @param credentialHeader the header that carries the credential
     * @param foreignCredentialValue the test credential that stands in for another user
     * @param frames captured frames
     * @return a finding when a foreign credential received the original user's reply
     */
    public List<Finding> run(
            HandshakeContext baseline,
            int channelId,
            String credentialHeader,
            String foreignCredentialValue,
            List<FrameRecord> frames) {
        List<Finding> findings = new ArrayList<>();
        checkForeignDetailed(
                        baseline, channelId, credentialHeader, foreignCredentialValue, frames)
                .getFinding()
                .ifPresent(findings::add);
        return findings;
    }

    /**
     * Returns the per-frame Enforced, Bypassed, Unclear or Skipped verdict.
     *
     * @param baseline a handshake context built from the captured session
     * @param channelId channel id the baseline was captured on, or -1 when unknown
     * @param credentialHeader the header that carries the credential
     * @param foreignCredentialValue the test credential that stands in for another user
     * @param frames captured frames
     * @return one result for each eligible client frame
     */
    public List<AuthorizationReplayResult> runTwoUser(
            HandshakeContext baseline,
            int channelId,
            String credentialHeader,
            String foreignCredentialValue,
            List<FrameRecord> frames) {
        return checkForeignDetailed(
                        baseline, channelId, credentialHeader, foreignCredentialValue, frames)
                .getResults();
    }

    private ReplayReport replay(
            HandshakeContext baseline,
            int channelId,
            String credentialHeader,
            String foreignCredentialValue,
            List<FrameRecord> frames) {
        List<AuthorizationReplayResult> results = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        List<FrameRecord> clientFrames = new ArrayList<>();
        if (frames != null && channelId >= 0) {
            for (FrameRecord frame : frames) {
                if (frame != null
                        && frame.getChannelId() == channelId
                        && "c2s".equals(frame.getDirection())
                        && frame.getPayload() != null
                        && frame.getOpcode() != 2) {
                    clientFrames.add(frame);
                }
            }
        }
        if (credentialHeader == null
                || credentialHeader.isBlank()
                || foreignCredentialValue == null
                || foreignCredentialValue.isEmpty()) {
            warnings.add(
                    "Authorization replay skipped: no foreignCredentialValue given.");
            return new ReplayReport(results, null, warnings);
        }
        if (clientFrames.isEmpty()) {
            warnings.add(
                    "Authorization replay skipped: no captured client frames are available for"
                            + " the selected channel.");
            return new ReplayReport(results, null, warnings);
        }
        HandshakeContext foreignContext =
                baseline.withoutCredentials()
                        .withHeader(credentialHeader.trim(), foreignCredentialValue);
        ConnectionOutcome originalOutcome = client.attempt(baseline);
        if (!originalOutcome.isAccepted()) {
            originalOutcome.close();
            warnings.add(
                    "Authorization replay is inconclusive: the original user baseline failed ("
                            + originalOutcome.describe()
                            + ").");
            for (FrameRecord frame : clientFrames) {
                results.add(
                        new AuthorizationReplayResult(
                                frame.getId(),
                                AuthorizationReplayResult.Status.UNCLEAR,
                                "original user baseline failed: " + originalOutcome.describe()));
            }
            return new ReplayReport(results, null, warnings);
        }
        ConnectionOutcome foreignOutcome = client.attempt(foreignContext);
        try (originalOutcome;
                foreignOutcome) {
            if (!foreignOutcome.isAccepted()) {
                AuthorizationReplayResult.Status status =
                        foreignOutcome.isRefused()
                                ? AuthorizationReplayResult.Status.ENFORCED
                                : AuthorizationReplayResult.Status.UNCLEAR;
                String detail = "foreign session: " + foreignOutcome.describe();
                for (FrameRecord frame : clientFrames) {
                    results.add(
                            new AuthorizationReplayResult(frame.getId(), status, detail));
                }
                return new ReplayReport(results, null, warnings);
            }
            ActiveSession original = originalOutcome.getSession();
            ActiveSession foreign = foreignOutcome.getSession();
            Finding finding = null;
            for (FrameRecord frame : clientFrames) {
                String originalPayload =
                        frame.getForwarded() != null
                                ? frame.getForwarded()
                                : frame.getPayload();
                if (isWriteFrame(originalPayload) && !allowWrites) {
                    results.add(
                            new AuthorizationReplayResult(
                                    frame.getId(),
                                    AuthorizationReplayResult.Status.SKIPPED,
                                    "write frame skipped: allowWriteReplay consent is off"));
                    continue;
                }
                String foreignPayload =
                        changeIds ? mutateIds(originalPayload) : originalPayload;
                if (!original.isOpen()) {
                    results.add(
                            new AuthorizationReplayResult(
                                    frame.getId(),
                                    AuthorizationReplayResult.Status.UNCLEAR,
                                    "original user session closed before this frame"));
                    continue;
                }
                Reply originalReply = original.sendTextAndWait(originalPayload, replyTimeout);
                Reply foreignReply = foreign.sendTextAndWait(foreignPayload, replyTimeout);
                AuthorizationReplayResult.Status status;
                String detail;
                if (foreignReply.isClosed() || !foreign.isOpen()) {
                    status = AuthorizationReplayResult.Status.ENFORCED;
                    detail = "foreign session was closed";
                } else if (originalReply.isClosed() || originalReply.isTimedOut()) {
                    status = AuthorizationReplayResult.Status.UNCLEAR;
                    detail = "original user reply was closed or timed out";
                } else if (foreignReply.isTimedOut()) {
                    status = AuthorizationReplayResult.Status.UNCLEAR;
                    detail = "foreign reply timed out";
                } else if (sameReply(originalReply, foreignReply)
                        && hasContent(originalReply)
                        && !isGenericAck(originalReply)) {
                    status = AuthorizationReplayResult.Status.BYPASSED;
                    detail = "foreign reply matched the original user reply";
                    if (finding == null) {
                        finding =
                                Finding.builder("authz-replay-foreign-credential", Severity.HIGH)
                                        .confidence(Confidence.MEDIUM)
                                        .title(
                                                "Foreign credential received the original"
                                                        + " user's reply")
                                        .description(
                                                "A fresh connection with a test credential replayed"
                                                        + " frame "
                                                        + frame.getId()
                                                        + " from the original session and got the"
                                                        + " same data reply. Confirm that the"
                                                        + " server does not grant access to"
                                                        + " another user's data.")
                                        .channelId(channelId)
                                        .frameId(frame.getId())
                                        .evidence(
                                                maskedCredential(
                                                                credentialHeader,
                                                                foreignCredentialValue)
                                                        + "; frame "
                                                        + frame.getId()
                                                        + " reply matched the original user")
                                        .cwe(639)
                                        .wascId(2)
                                        .uri(
                                                baseline.getUri() == null
                                                        ? null
                                                        : baseline.getUri().toString())
                                        .requestHeaders(baseline.getHeaders())
                                        .origin(baseline.getOrigin())
                                        .attack(foreignPayload)
                                        .build();
                    }
                } else if (sameReply(originalReply, foreignReply)
                        && hasContent(originalReply)
                        && isGenericAck(originalReply)) {
                    status = AuthorizationReplayResult.Status.UNCLEAR;
                    detail = "both replies were only a generic acknowledgement";
                } else if (differs(originalReply, foreignReply)) {
                    status = AuthorizationReplayResult.Status.ENFORCED;
                    detail = "foreign reply differed from the original user reply";
                } else {
                    status = AuthorizationReplayResult.Status.UNCLEAR;
                    detail = "no data in the reply to compare";
                }
                results.add(new AuthorizationReplayResult(frame.getId(), status, detail));
            }
            return new ReplayReport(results, finding, warnings);
        }
    }

    /** Returns true when a frame looks like a state-changing command. */
    static boolean isWriteFrame(String payload) {
        if (payload == null) {
            return false;
        }
        String trimmed = payload.trim();
        if (trimmed.startsWith("SEND")
                || trimmed.startsWith("DELETE")
                || trimmed.startsWith("UNSUBSCRIBE")) {
            return true;
        }
        try {
            JsonText.Node root = JsonText.parse(trimmed);
            if (!root.isObject()) {
                return false;
            }
            for (String key : ACTION_KEYS) {
                JsonText.Node node = root.get(key);
                String value = JsonText.scalarString(node);
                if (value != null && containsWriteWord(value)) {
                    return true;
                }
            }
            return false;
        } catch (RuntimeException e) {
            // Socket.IO / JSON-RPC style envelopes: look for a leading event verb.
            String lower = trimmed.toLowerCase(Locale.ROOT);
            for (String word : WRITE_WORDS) {
                if (lower.matches("(?s).*[\"']" + word + "[\"'].*")) {
                    return true;
                }
            }
            return false;
        }
    }

    private static boolean containsWriteWord(String value) {
        String lower = value.toLowerCase(Locale.ROOT);
        for (String word : WRITE_WORDS) {
            if (lower.equals(word)
                    || lower.contains(word + ".")
                    || lower.contains(word + "_")
                    || lower.contains(word + "-")
                    || lower.startsWith(word + ":")) {
                return true;
            }
            // Common camelCase values such as deleteItem or updateUser.
            if (lower.startsWith(word)
                    && lower.length() > word.length()
                    && Character.isUpperCase(value.charAt(word.length()))) {
                return true;
            }
        }
        return false;
    }

    /** Changes id-like scalar values in a JSON payload for the foreign user replay. */
    static String mutateIds(String payload) {
        if (payload == null) {
            return null;
        }
        try {
            JsonText.Node root = JsonText.parse(payload.trim());
            List<int[]> edits = new ArrayList<>(); // start, end, replacement index
            List<String> replacements = new ArrayList<>();
            collectIdEdits(root, edits, replacements);
            if (edits.isEmpty()) {
                return payload;
            }
            List<Edit> ordered = new ArrayList<>();
            for (int i = 0; i < edits.size(); i++) {
                int[] span = edits.get(i);
                ordered.add(new Edit(span[0], span[1], replacements.get(i)));
            }
            ordered.sort(Comparator.comparingInt((Edit e) -> e.start).reversed());
            String out = payload;
            for (Edit edit : ordered) {
                out = out.substring(0, edit.start) + edit.replacement + out.substring(edit.end);
            }
            return out;
        } catch (RuntimeException e) {
            return payload;
        }
    }

    private static final class Edit {
        final int start;
        final int end;
        final String replacement;

        Edit(int start, int end, String replacement) {
            this.start = start;
            this.end = end;
            this.replacement = replacement;
        }
    }

    private static void collectIdEdits(
            JsonText.Node node, List<int[]> edits, List<String> replacements) {
        if (node == null) {
            return;
        }
        if (node.isObject()) {
            for (JsonText.Entry entry : node.getEntries()) {
                JsonText.Node value = entry.getValue();
                if (isIdKey(entry.getKey())) {
                    collectIdValueEdits(value, edits, replacements);
                } else {
                    collectIdEdits(value, edits, replacements);
                }
            }
        } else if (node.isArray()) {
            for (JsonText.Node element : node.getElements()) {
                collectIdEdits(element, edits, replacements);
            }
        }
    }

    private static void collectIdValueEdits(
            JsonText.Node value, List<int[]> edits, List<String> replacements) {
        if (value == null) {
            return;
        }
        if (value.isArray()) {
            for (JsonText.Node element : value.getElements()) {
                collectIdValueEdits(element, edits, replacements);
            }
            return;
        }
        String mutated = mutateIdValue(value);
        if (mutated != null) {
            edits.add(new int[] {value.getStart(), value.getEnd()});
            replacements.add(mutated);
        }
    }

    private static String mutateIdValue(JsonText.Node value) {
        if (value.isString()) {
            String original = JsonText.string(value);
            if (original == null) {
                return null;
            }
            String marker = "CW-B-" + Integer.toHexString(Math.abs(original.hashCode()));
            return JsonText.quote(marker);
        }
        if (value.getKind() == JsonText.Kind.NUMBER) {
            try {
                BigInteger number = new BigInteger(value.getRaw());
                return number.add(BigInteger.ONE).toString();
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    private static boolean isIdKey(String key) {
        if (key == null) {
            return false;
        }
        String lower = key.toLowerCase(Locale.ROOT);
        return lower.equals("id")
                || lower.equals("_id")
                || lower.equals("-id")
                || lower.endsWith("_id")
                || lower.endsWith("-id")
                || lower.endsWith("id") && key.length() > 2 && Character.isUpperCase(key.charAt(key.length() - 2))
                || lower.equals("uuid")
                || lower.equals("guid")
                || lower.equals("objectid")
                || lower.equals("elementid")
                || lower.equals("viewmodelid")
                || lower.equals("userid")
                || lower.equals("accountid")
                || lower.equals("tenantid")
                || lower.equals("orderid")
                || lower.equals("itemid")
                || lower.equals("recordid")
                || lower.equals("documentid");
    }

    /** Returns true when a reply only acknowledges success and carries no data. */
    static boolean isGenericAck(Reply reply) {
        if (reply == null || reply.getText() == null) {
            return false;
        }
        String text = reply.getText().trim();
        String lower = text.toLowerCase(Locale.ROOT);
        if (lower.matches("(ok|ack|success|accepted|done)")) {
            return true;
        }
        try {
            JsonText.Node root = JsonText.parse(text);
            if (!root.isObject() || root.getEntries().isEmpty()) {
                return false;
            }
            for (JsonText.Entry entry : root.getEntries()) {
                String key = entry.getKey().toLowerCase(Locale.ROOT);
                if (!List.of(
                                "ok",
                                "success",
                                "ack",
                                "acknowledged",
                                "accepted",
                                "status",
                                "code",
                                "message",
                                "msg")
                        .contains(key)) {
                    return false;
                }
            }
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static boolean sameReply(Reply first, Reply second) {
        if (first.isClosed() != second.isClosed()
                || first.isTimedOut() != second.isTimedOut()) {
            return false;
        }
        if (first.getText() != null && second.getText() != null) {
            return first.getText().equals(second.getText());
        }
        if (first.getData() != null && second.getData() != null) {
            return Arrays.equals(first.getData(), second.getData());
        }
        return false;
    }

    private static boolean differs(Reply first, Reply second) {
        if (first.getText() != null || second.getText() != null) {
            return !java.util.Objects.equals(first.getText(), second.getText());
        }
        if (first.getData() != null || second.getData() != null) {
            return !Arrays.equals(first.getData(), second.getData());
        }
        return false;
    }

    private static boolean hasContent(Reply reply) {
        if (reply.getText() != null && !reply.getText().isBlank()) {
            return true;
        }
        byte[] data = reply.getData();
        return data != null && data.length > 0;
    }

    /** Returns a masked credential line so the secret is not stored in evidence. */
    static String maskedCredential(String header, String value) {
        String name = header == null ? "" : header.trim();
        String masked = maskCredentialValue(name, value);
        return name.isBlank() ? masked : name + ": " + masked;
    }

    /** Masks the secret part of a credential value. */
    public static String maskCredentialValue(String header, String value) {
        if (value == null) {
            return "***";
        }
        String lowerHeader = header == null ? "" : header.toLowerCase(Locale.ROOT);
        if (lowerHeader.contains("cookie")) {
            String[] parts = value.split(";");
            List<String> out = new ArrayList<>();
            for (String part : parts) {
                String trimmed = part.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                int eq = trimmed.indexOf('=');
                if (eq > 0) {
                    out.add(trimmed.substring(0, eq) + "=***");
                } else {
                    out.add("***");
                }
            }
            return out.isEmpty() ? "***" : String.join("; ", out);
        }
        String trimmed = value.trim();
        int space = trimmed.indexOf(' ');
        if (space > 0) {
            String scheme = trimmed.substring(0, space);
            if (scheme.equalsIgnoreCase("bearer")
                    || scheme.equalsIgnoreCase("basic")
                    || scheme.equalsIgnoreCase("token")) {
                return scheme + " ***";
            }
        }
        return "***";
    }
}
