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
import com.crimsonwall.crimsonwebsocket.protocol.StompDecoder;
import java.math.BigInteger;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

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
                    "reset",
                    "clear",
                    "cancel",
                    "pay",
                    "transfer",
                    "assign",
                    "modify",
                    "edit",
                    "drop",
                    "destroy",
                    "purge",
                    "truncate",
                    "enable",
                    "disable",
                    "grant",
                    "revoke",
                    "approve",
                    "reject",
                    "register",
                    "upload",
                    "import",
                    "mutation",
                    "mark",
                    "toggle",
                    "make",
                    "upsert",
                    "replace",
                    "apply",
                    "close",
                    "unlock",
                    "unsubscribe",
                    "deactivate",
                    "activate",
                    "wipe",
                    "erase",
                    "freeze",
                    "suspend",
                    "terminate",
                    "reboot",
                    "restart",
                    "shutdown");

    // These words name a change only at the start of a name, such as "openTicket".
    // In "getOpenOrders" they describe the data.
    private static final Set<String> LEADING_WRITE_WORDS =
            Set.of("run", "change", "new", "open", "lock");

    // A name that starts with one of these verbs reads data.
    private static final Set<String> READ_VERBS =
            Set.of(
                    "get",
                    "list",
                    "read",
                    "fetch",
                    "find",
                    "search",
                    "query",
                    "view",
                    "show",
                    "lookup",
                    "describe",
                    "watch",
                    "retrieve",
                    "download",
                    "preview",
                    // A subscribe call asks for data. "unsubscribe" is a different word.
                    "subscribe");

    // These words show a read only when they are the full name part.
    private static final Set<String> READ_NAMES =
            Set.of(
                    "count",
                    "subscription",
                    "ping",
                    "status",
                    "whoami",
                    "connect",
                    "connection",
                    "stomp",
                    "history",
                    "info");

    // A joined name can hold a second action, such as "getAndIncrement".
    private static final Set<String> JOIN_WORDS = Set.of("and", "or", "then");

    // These keys always hold the name of the operation.
    private static final Set<String> OPERATION_KEYS =
            Set.of(
                    "operationname",
                    "procedure",
                    "proc",
                    "fn",
                    "func",
                    "function",
                    "rpc",
                    "handler",
                    "methodname",
                    "actionname",
                    "commandname");

    // These keys hold the operation name only when no other name is specific.
    private static final Set<String> WEAK_OPERATION_KEYS = Set.of("name", "path", "route");

    // These keys show a stored GraphQL document. The frame does not show what it does.
    private static final List<String> STORED_QUERY_KEYS =
            List.of(
                    "documentId",
                    "queryId",
                    "docId",
                    "doc_id",
                    "hash",
                    "sha256Hash",
                    "persistedQuery");

    // These keys hold command text, such as SQL. The check cannot understand it.
    private static final Set<String> COMMAND_TEXT_KEYS =
            Set.of("sql", "statement", "stmt", "cql", "script");

    // Words that only say that a frame is a request.
    private static final Set<String> ENVELOPE_WORDS =
            Set.of("request", "req", "message", "msg", "call", "invoke", "invocation", "rpc", "start");

    // The name search also reads the objects below these keys.
    private static final Set<String> NESTED_KEYS =
            Set.of(
                    "payload",
                    "params",
                    "data",
                    "body",
                    "arguments",
                    "request",
                    "message",
                    "msg",
                    "command",
                    "call",
                    "rpc");

    private static final Set<String> CORRELATION_KEYS =
            Set.of(
                    "requestId",
                    "request_id",
                    "correlationId",
                    "correlation_id",
                    "operationId",
                    "invocationId");

    private static final Set<String> ENVELOPE_KEYS =
            Set.of(
                    "jsonrpc",
                    "method",
                    "type",
                    "op",
                    "action",
                    "event",
                    "command",
                    "params",
                    "payload");

    // GraphQL strings and comments can hold any text. The search removes them first.
    private static final Pattern GRAPHQL_TEXT =
            Pattern.compile(
                    "\"\"\"(?s:.*?)\"\"\"|\"(?:[^\"\\\\\n]|\\\\.)*+\"|#[^\r\n]*");

    // A plain text command holds only these characters.
    private static final Pattern PLAIN_COMMAND = Pattern.compile("[A-Za-z0-9_.:/-]+");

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

    private Runnable checkpoint = () -> {};

    /** Sets the step that runs before each frame. It throws to stop the replay. */
    public AuthReplayChecker withCheckpoint(Runnable step) {
        this.checkpoint = step == null ? () -> {} : step;
        return this;
    }

    /**
     * Creates a checker.
     *
     * @param client the active client used to open each test connection
     */
    public AuthReplayChecker(ActiveWsClient client) {
        this(client, Duration.ofSeconds(5), false, false);
    }

    /**
     * Creates a checker with a chosen reply timeout.
     *
     * @param client the active client used to open each test connection
     * @param replyTimeout time to wait for a reply to each replayed frame
     */
    public AuthReplayChecker(ActiveWsClient client, Duration replyTimeout) {
        this(client, replyTimeout, false, false);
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
                // Stop when the scan is cancelled.
                checkpoint.run();
                if (!allowWrites && !isReadFrame(originalPayload)) {
                    results.add(
                            new AuthorizationReplayResult(
                                    frame.getId(),
                                    AuthorizationReplayResult.Status.SKIPPED,
                                    "frame not known as a read: allowWriteReplay consent is off"));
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
                Set<String> correlation = requestCorrelationKeys(originalPayload);
                Reply originalReply =
                        withoutCorrelation(
                                original.sendTextAndWait(originalPayload, replyTimeout),
                                correlation);
                Reply foreignReply =
                        withoutCorrelation(
                                foreign.sendTextAndWait(foreignPayload, replyTimeout),
                                correlation);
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
                        && isErrorReply(originalReply)) {
                    status = AuthorizationReplayResult.Status.UNCLEAR;
                    detail = "both replies were the same error";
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

    /** Returns true when a frame has a name with a verb that changes data. */
    public static boolean isWriteFrame(String payload) {
        return hasWriteName(frameNames(payload));
    }

    private static boolean hasWriteName(Names names) {
        for (String name : names.all) {
            for (String part : name.split("[./:]")) {
                List<String> words = words(part);
                for (int i = 0; i < words.size(); i++) {
                    if (WRITE_WORDS.contains(words.get(i))
                            || i == 0 && LEADING_WRITE_WORDS.contains(words.get(i))) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * Returns true only when a frame clearly reads data. A frame in doubt is not a read.
     *
     * @param payload frame text
     * @return true when each action and operation name reads data
     */
    public static boolean isReadFrame(String payload) {
        Names names = frameNames(payload);
        if (names.doubt || hasWriteName(names)) {
            return false;
        }
        List<String> required = new ArrayList<>(names.actions);
        required.addAll(names.weak);
        boolean read = false;
        boolean specific = false;
        for (String name : required) {
            List<String> words = words(name);
            if (words.isEmpty() || words.stream().allMatch(ENVELOPE_WORDS::contains)) {
                continue;
            }
            if (!isReadName(name)) {
                return false;
            }
            read = true;
            specific |= !"query".equalsIgnoreCase(name);
        }
        // A query text that is not GraphQL can be a command. "query" alone does not clear it.
        return read && (!names.opaqueQuery || specific);
    }

    /** Returns true when the last part of a name, such as "users.list", reads data. */
    private static boolean isReadName(String name) {
        if (words(name).stream().anyMatch(JOIN_WORDS::contains)) {
            return false;
        }
        String[] parts = name.split("[./:]");
        List<String> last = words(parts.length == 0 ? "" : parts[parts.length - 1]);
        if (last.isEmpty()) {
            return false;
        }
        if (READ_VERBS.contains(last.get(0))) {
            return true;
        }
        // "connection_init" opens a GraphQL-WS session and changes no data.
        return last.size() == 1 && READ_NAMES.contains(last.get(0))
                || last.equals(List.of("connection", "init"));
    }

    /**
     * Returns true when a name tells that a "name" value at or below it is only data. Examples are
     * "getUser" and "subscribe".
     */
    private static boolean isSpecificRead(String name) {
        List<String> words = words(name);
        return isReadName(name) && (words.size() > 1 || words.contains("subscribe"));
    }

    /** The names that a frame carries. */
    private static final class Names {
        // Each name. The write check reads this list.
        final List<String> all = new ArrayList<>();
        // Names that must read data.
        final List<String> actions = new ArrayList<>();
        // Names that must read data. No specific action covers them.
        final List<String> weak = new ArrayList<>();
        // The frame has a part that the check cannot understand.
        boolean doubt;
        // A "query" value is not a GraphQL document.
        boolean opaqueQuery;

        void action(String name) {
            all.add(name);
            actions.add(name);
        }

        /** Adds a value to the write check. A text with spaces is data, not a name. */
        void check(String value) {
            if (value.chars().noneMatch(Character::isWhitespace)) {
                all.add(value);
            }
        }
    }

    private static Names frameNames(String payload) {
        Names names = new Names();
        if (payload == null) {
            return names;
        }
        // SignalR can put more than one record in a frame.
        for (String record : payload.split("\u001e")) {
            String text = record.trim();
            if (!text.isEmpty()) {
                collectNames(text, names);
            }
        }
        return names;
    }

    private static void collectNames(String text, Names names) {
        try {
            if (text.startsWith("{")) {
                collectNames(JsonText.parse(text), names, 0, false);
                return;
            }
            int array = text.indexOf('[');
            // Socket.IO puts a number before the array. A plain array has no number.
            if (array == 0
                    || array > 0 && text.substring(0, array).matches("[0-9][^\\[]*")) {
                collectEvent(JsonText.parse(text.substring(array)), names);
                return;
            }
        } catch (RuntimeException | StackOverflowError e) {
            names.doubt = true;
        }
        // STOMP and plain text: the first word is the command.
        String command = text.split("\\s", 2)[0];
        names.action(command);
        if (!PLAIN_COMMAND.matcher(command).matches()) {
            names.doubt = true;
        }
        int body = text.replace("\r\n", "\n").indexOf("\n\n");
        if (new StompDecoder().supports(text)) {
            if (body > 0) {
                String json = text.replace("\r\n", "\n").substring(body + 2).trim();
                if (json.startsWith("{")) {
                    // Remove the NUL end byte of STOMP.
                    collectNames(json.replace("\u0000", "").trim(), names);
                }
            }
        } else if (words(text.substring(command.length())).stream()
                .anyMatch(WRITE_WORDS::contains)) {
            names.doubt = true;
        }
    }

    /** Reads an event array. The first text item is the event name. */
    private static void collectEvent(JsonText.Node node, Names names) {
        if (!node.isArray() || node.getElements().isEmpty()) {
            return;
        }
        List<JsonText.Node> items = node.getElements();
        String operation = null;
        // The number of items that the check reads as names.
        int used = 0;
        String event = JsonText.scalarString(items.get(0));
        if (items.get(0).isString() && event != null) {
            names.action(event);
            operation = event;
            used = 1;
            // In ["call", "deleteUser"] the second item is the operation.
            if (items.size() > 1
                    && items.get(1).isString()
                    && words(event).stream().allMatch(ENVELOPE_WORDS::contains)) {
                operation = JsonText.string(items.get(1));
                names.action(operation);
                used = 2;
            }
        }
        boolean read = operation != null && isReadName(operation);
        boolean shadow = operation != null && isSpecificRead(operation);
        for (int i = 0; i < items.size(); i++) {
            JsonText.Node element = items.get(i);
            if (i >= used && element.isString()) {
                // A string after a read name is data. Other strings can name an operation.
                if (!read) {
                    names.doubt = true;
                }
                names.check(JsonText.string(element));
            }
            collectNames(element, names, 1, shadow);
        }
    }

    /**
     * Reads the names of a JSON value.
     *
     * @param shadow true when a specific read name at a higher level covers "name" values
     */
    private static void collectNames(
            JsonText.Node node, Names names, int depth, boolean shadow) {
        if (node == null || !node.isObject() && !node.isArray()) {
            return;
        }
        if (depth > 6) {
            // The check does not read deeper levels.
            names.doubt = true;
            return;
        }
        if (node.isArray()) {
            for (JsonText.Node element : node.getElements()) {
                collectNames(element, names, depth + 1, shadow);
            }
            return;
        }
        // Read the GraphQL document first. It decides how to read "operationName".
        boolean document = false;
        String query = JsonText.scalarString(node.get("query"));
        if (node.get("query") != null && node.get("query").isString() && query != null) {
            document = collectGraphQl(query, names);
        }
        if (!document && isStoredQuery(node)) {
            names.doubt = true;
        }
        // Find the action names of this object first. They cover its "name" values.
        boolean covered = shadow;
        boolean readHere = false;
        boolean envelopeHere = false;
        for (JsonText.Entry entry : node.getEntries()) {
            String key = entry.getKey().toLowerCase(Locale.ROOT);
            JsonText.Node value = entry.getValue();
            if (!value.isString()
                    || !isActionKey(key)
                    || document && "operationname".equals(key)) {
                continue;
            }
            String name = JsonText.string(value);
            List<String> words = words(name);
            covered |= isSpecificRead(name);
            readHere |= isReadName(name);
            envelopeHere |= !words.isEmpty() && words.stream().allMatch(ENVELOPE_WORDS::contains);
        }
        // In {"method":"call","params":["wipeUsers"]} a list item names the operation.
        boolean positional = envelopeHere && !readHere && !covered;
        for (JsonText.Entry entry : node.getEntries()) {
            String key = entry.getKey().toLowerCase(Locale.ROOT);
            JsonText.Node value = entry.getValue();
            String scalar = value.isString() ? JsonText.string(value) : null;
            if (scalar != null && document && "operationname".equals(key)) {
                names.all.add(scalar);
            } else if (scalar != null && isActionKey(key)) {
                names.action(scalar);
            } else if (scalar != null && WEAK_OPERATION_KEYS.contains(key)) {
                names.check(scalar);
                if (!covered) {
                    names.weak.add(scalar);
                }
            } else if (scalar != null && COMMAND_TEXT_KEYS.contains(key)) {
                names.doubt = true;
            } else if (isActionKey(key) && (value.isObject() || value.isArray())) {
                // The object holds the operation. No higher action covers its names.
                int before = names.actions.size() + names.weak.size();
                if (NESTED_KEYS.contains(key)) {
                    collectNames(value, names, depth + 1, false);
                }
                if (before == names.actions.size() + names.weak.size()) {
                    names.doubt = true;
                }
            } else if (NESTED_KEYS.contains(key)) {
                if (positional
                        && value.isArray()
                        && value.getElements().stream().anyMatch(JsonText.Node::isString)) {
                    names.doubt = true;
                }
                collectNames(value, names, depth + 1, covered);
            }
        }
    }

    /** Returns true for a key that holds the name of an action or an operation. */
    private static boolean isActionKey(String key) {
        return ACTION_KEYS.contains(key) || OPERATION_KEYS.contains(key) || "target".equals(key);
    }

    /** Returns true when an object asks for a stored query and shows no query text. */
    private static boolean isStoredQuery(JsonText.Node node) {
        if (node.get("operationName") != null || node.get("extensions") != null) {
            return true;
        }
        String type = JsonText.scalarString(node.get("type"));
        JsonText.Node payload = node.get("payload");
        if (!("subscribe".equals(type) || "start".equals(type))
                || payload == null
                || !payload.isObject()
                || payload.get("query") != null) {
            return false;
        }
        // An "id" without query text can also name a stored query.
        return payload.get("id") != null
                || STORED_QUERY_KEYS.stream().anyMatch(key -> payload.get(key) != null);
    }

    /**
     * Adds the operation type of a GraphQL document.
     *
     * @return true when the text is a GraphQL document
     */
    private static boolean collectGraphQl(String query, Names names) {
        // GraphQL ignores commas and a byte order mark.
        String text =
                GRAPHQL_TEXT
                        .matcher(query)
                        .replaceAll(" ")
                        .replace(',', ' ')
                        .replace('\uFEFF', ' ')
                        .trim();
        // Only a word outside all brackets gives an operation type.
        StringBuilder outside = new StringBuilder();
        int depth = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '{' || c == '(' || c == '[') {
                depth++;
                outside.append(' ');
            } else if (c == '}' || c == ')' || c == ']') {
                depth--;
                outside.append(' ');
            } else if (depth == 0) {
                outside.append(c);
            }
        }
        if (Arrays.asList(outside.toString().split("\\W+")).contains("mutation")) {
            names.action("mutation");
            return true;
        }
        if (text.startsWith("{") || text.matches("(?s)(query|subscription|fragment)\\b.*\\{.*")) {
            names.action("query");
            return true;
        }
        List<String> words = words(text);
        if (text.contains("{")
                || text.contains(";")
                || !words.isEmpty() && WRITE_WORDS.contains(words.get(0))) {
            names.doubt = true;
        }
        names.opaqueQuery = true;
        return false;
    }

    /** Splits a name at camel case and at each character that is not a letter. */
    private static List<String> words(String name) {
        String spaced =
                name.replaceAll("([a-z0-9])([A-Z])", "$1 $2")
                        .replaceAll("([A-Z]+)([A-Z][a-z])", "$1 $2");
        List<String> out = new ArrayList<>();
        for (String word : spaced.split("[^A-Za-z]+")) {
            if (!word.isEmpty()) {
                out.add(word.toLowerCase(Locale.ROOT));
            }
        }
        return out;
    }

    /** Returns the top-level keys of a request that match a reply to its request. */
    static Set<String> correlationKeys(JsonText.Node root) {
        Set<String> keys = new LinkedHashSet<>();
        if (root == null || !root.isObject()) {
            return keys;
        }
        // "id" is a request number only when the object is a message envelope.
        boolean envelope =
                root.getEntries().stream().anyMatch(e -> ENVELOPE_KEYS.contains(e.getKey()));
        for (JsonText.Entry entry : root.getEntries()) {
            String key = entry.getKey();
            if (CORRELATION_KEYS.contains(key) || envelope && "id".equals(key)) {
                keys.add(key);
            }
        }
        return keys;
    }

    private static Set<String> requestCorrelationKeys(String request) {
        try {
            return correlationKeys(JsonText.parse(withoutSeparator(request)));
        } catch (RuntimeException | StackOverflowError e) {
            return Set.of();
        }
    }

    private static String withoutSeparator(String text) {
        return text == null ? "" : text.replace("\u001e", "").trim();
    }

    /** Removes the request correlation fields from a reply before the compare step. */
    private static Reply withoutCorrelation(Reply reply, Set<String> keys) {
        if (reply.getText() == null || keys.isEmpty()) {
            return reply;
        }
        String text = withoutSeparator(reply.getText());
        try {
            for (String key : keys) {
                JsonText.Node root = JsonText.parse(text);
                if (root.isObject() && root.get(key) != null) {
                    String removed = JsonText.remove(text, key);
                    text = removed == null ? text : removed;
                }
            }
        } catch (RuntimeException | StackOverflowError e) {
            return reply;
        }
        return Reply.text(text, reply.getElapsedMs());
    }

    /** Returns true when a reply reports an error. Equal errors do not show access. */
    static boolean isErrorReply(Reply reply) {
        if (reply == null || reply.getText() == null) {
            return false;
        }
        try {
            JsonText.Node root = JsonText.parse(withoutSeparator(reply.getText()));
            for (String key : List.of("error", "errors")) {
                JsonText.Node node = root.get(key);
                if (node != null && !node.isNull()) {
                    return true;
                }
            }
            return false;
        } catch (RuntimeException | StackOverflowError e) {
            return false;
        }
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
            Set<String> keep = correlationKeys(root);
            if (root.isObject()) {
                for (JsonText.Entry entry : root.getEntries()) {
                    if (keep.contains(entry.getKey())) {
                        continue;
                    }
                    if (isIdKey(entry.getKey())) {
                        collectIdValueEdits(entry.getValue(), edits, replacements);
                    } else {
                        collectIdEdits(entry.getValue(), edits, replacements);
                    }
                }
            } else {
                collectIdEdits(root, edits, replacements);
            }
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
                JsonText.Node value = entry.getValue();
                // A true, false or null result carries no data.
                if ("jsonrpc".equals(key)
                        || "result".equals(key)
                                && (value.isNull()
                                        || value.getKind() == JsonText.Kind.BOOLEAN)) {
                    continue;
                }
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
