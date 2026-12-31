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

import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.model.Confidence;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;

/**
 * Tests whether an already-open WebSocket keeps working after the HTTP session is ended.
 *
 * <p>The checker opens a socket, performs the logout HTTP request with the captured session
 * headers, sends a harmless probe frame, and reports when the server still replies with data.
 */
public final class SessionLifeChecker {

    private static final Logger LOGGER = LogManager.getLogger(SessionLifeChecker.class);

    /** Default harmless probe frame. */
    public static final String DEFAULT_PROBE = "{\"type\":\"ping\",\"id\":\"CW-LOGOUT-PROBE\"}";

    private final ActiveWsClient client;
    private final Duration replyTimeout;

    private final SafetyGate gate;

    /**
     * Creates a checker.
     *
     * @param client the active client used for the WebSocket connection
     * @param replyTimeout time to wait for the probe reply
     */
    public SessionLifeChecker(ActiveWsClient client, Duration replyTimeout) {
        this(client, replyTimeout, new SafetyGate());
    }

    /** Creates a checker with a chosen safety gate, for tests. */
    SessionLifeChecker(ActiveWsClient client, Duration replyTimeout, SafetyGate gate) {
        this.gate = gate;
        this.client = client;
        this.replyTimeout = replyTimeout == null ? Duration.ofSeconds(5) : replyTimeout;
    }

    /**
     * Runs the logout session-life test.
     *
     * @param baseline captured handshake baseline
     * @param channelId channel id, or -1
     * @param logoutUrl HTTP logout URL, or blank to skip the logout request
     * @param logoutMethod HTTP method, such as GET or POST
     * @param probeFrame harmless frame to send after logout
     * @return a finding when the socket still returns data, empty when it is closed or silent
     */
    public Optional<Finding> check(
            HandshakeContext baseline,
            int channelId,
            String logoutUrl,
            String logoutMethod,
            String probeFrame) {
        if (baseline == null) {
            return Optional.empty();
        }
        if (logoutUrl == null || logoutUrl.isBlank()) {
            LOGGER.debug("logout test skipped: no logout URL given");
            return Optional.empty();
        }
        // The logout URL is a second target. Apply mode and scope to it.
        gate.checkTarget(logoutUrl.trim());
        ConnectionOutcome outcome = client.attempt(baseline);
        if (!outcome.isAccepted()) {
            outcome.close();
            return Optional.empty();
        }
        try (outcome) {
            ActiveSession session = outcome.getSession();
            String probe = probeFrame == null || probeFrame.isBlank() ? DEFAULT_PROBE : probeFrame;
            // Get the reply before logout, to compare with the reply after logout.
            Reply before = session.sendTextAndWait(probe, replyTimeout);
            boolean logoutOk =
                    performLogout(logoutContext(baseline, logoutUrl), logoutUrl, logoutMethod);
            if (!logoutOk) {
                return Optional.empty();
            }
            if (!session.isOpen()) {
                return Optional.empty();
            }
            Reply reply = session.sendTextAndWait(probe, replyTimeout);
            if (reply.isClosed() || reply.isTimedOut() || !session.isOpen()) {
                return Optional.empty();
            }
            boolean hasData =
                    (reply.getText() != null && !reply.getText().isBlank())
                            || (reply.getData() != null && reply.getData().length > 0);
            if (!hasData || isHeartbeat(reply) || !sameAnswer(before, reply)) {
                return Optional.empty();
            }
            return Optional.of(
                    Finding.builder("session-stays-open-after-logout", Severity.HIGH)
                            .confidence(Confidence.MEDIUM)
                            .title("WebSocket stayed active after logout")
                            .description(
                                    "An open WebSocket connection still returned data after the"
                                            + " HTTP session logout request was sent to "
                                            + logoutUrl
                                            + ". Ending a browser session should close or"
                                            + " invalidate its open sockets and stop data"
                                            + " replies on them.")
                            .channelId(channelId)
                            .evidence(
                                    "Logout "
                                            + logoutMethod
                                            + " "
                                            + logoutUrl
                                            + "; probe reply: "
                                            + clip(reply.getText()))
                            .attack(probe)
                            .cwe(613)
                            .wascId(15)
                            .uri(baseline.getUri() == null ? null : baseline.getUri().toString())
                            .requestHeaders(baseline.getHeaders())
                            .origin(baseline.getOrigin())
                            .build());
        }
    }

    /** Removes the channel credentials when the logout URL is on another host. */
    static HandshakeContext logoutContext(HandshakeContext baseline, String logoutUrl) {
        URI channel = baseline.getUri();
        try {
            URI target = URI.create(logoutUrl.trim());
            String scheme = String.valueOf(target.getScheme());
            boolean secure = "https".equalsIgnoreCase(scheme) || "wss".equalsIgnoreCase(scheme);
            // Do not send secure channel credentials over cleartext.
            boolean downgrade = channel != null && "wss".equalsIgnoreCase(channel.getScheme())
                    && !secure;
            if (channel != null
                    && channel.getHost() != null
                    && channel.getHost().equalsIgnoreCase(target.getHost())
                    && !downgrade) {
                return baseline;
            }
        } catch (IllegalArgumentException e) {
            LOGGER.debug("cannot read the logout URL: {}", e.getMessage());
        }
        return baseline.withoutCredentials();
    }

    /** Returns true for a pong or an empty acknowledgement. These carry no session data. */
    private static boolean isHeartbeat(Reply reply) {
        if (reply.getText() == null) {
            return false;
        }
        String text = reply.getText().replace("\u001e", "").trim();
        if (text.equalsIgnoreCase("pong") || AuthReplayChecker.isGenericAck(reply)) {
            return true;
        }
        try {
            String type = JsonText.scalarString(JsonText.parse(text).get("type"));
            return type != null
                    && List.of("pong", "ping", "ka", "heartbeat", "connection_keep_alive", "ack", "6")
                            .contains(type.toLowerCase(java.util.Locale.ROOT));
        } catch (RuntimeException | StackOverflowError e) {
            return false;
        }
    }

    // These fields give the result of a request. Their values must not change.
    private static final Set<String> STATUS_KEYS =
            Set.of(
                    "status",
                    "statuscode",
                    "status_code",
                    "code",
                    "ok",
                    "success",
                    "authenticated",
                    "authorized",
                    "type",
                    "error",
                    "errors");

    /** Returns true when the reply after logout matches the reply before logout. */
    static boolean sameAnswer(Reply before, Reply after) {
        // Without a good reply before logout, there is nothing to compare.
        if (before.isTimedOut() || before.isClosed()) {
            return false;
        }
        if (AuthReplayChecker.isErrorReply(after)) {
            return false;
        }
        // A probe that fails before logout gives no proof. A constant error is equal each time.
        if (isFailure(before)) {
            return false;
        }
        // A new denial after logout shows that the server ended the session.
        if (isDenial(after.getText()) && !isDenial(before.getText())) {
            return false;
        }
        if (before.getText() == null || after.getText() == null) {
            byte[] first = before.getData();
            return before.getText() == null
                    && after.getText() == null
                    && first != null
                    && first.length > 0
                    && Arrays.equals(first, after.getData());
        }
        if (before.getText().equals(after.getText())) {
            return true;
        }
        // Values such as a time stamp can differ. Compare names, types and status values.
        try {
            JsonText.Node first = JsonText.parse(before.getText().replace("\u001e", "").trim());
            JsonText.Node second = JsonText.parse(after.getText().replace("\u001e", "").trim());
            return (first.isObject() && !first.getEntries().isEmpty()
                            || first.isArray() && !first.getElements().isEmpty())
                    && sameShape(first, second, 0);
        } catch (RuntimeException | StackOverflowError e) {
            return false;
        }
    }

    // These phrases show that the server refuses the request.
    private static final Pattern DENIAL =
            Pattern.compile(
                    "\\b(unauthori[sz]ed|unauthenticated|forbidden|denied"
                            + "|not (logged|signed) ?in|not (authori[sz]ed|authenticated)"
                            + "|(login|log in|sign in|signin|authentication|auth) required"
                            + "|please (log ?in|sign ?in)|(session|token) (has )?expired"
                            + "|invalid (session|token)|(logged|signed) out)\\b");

    // These words in a result field show that the request failed.
    private static final Pattern FAILURE =
            Pattern.compile("\\b(error|unknown|unsupported|invalid|fail|failed|failure)\\b");

    /** Returns true when a text holds a denial phrase. */
    private static boolean isDenial(String text) {
        return text != null && DENIAL.matcher(plain(text)).find();
    }

    /** Makes a text lower case and changes "_" and "-" to spaces. */
    private static String plain(String text) {
        return text.toLowerCase(Locale.ROOT).replace('_', ' ').replace('-', ' ');
    }

    /** Returns true when a reply reports that its request failed. */
    private static boolean isFailure(Reply reply) {
        if (reply.getText() == null) {
            return false;
        }
        String text = reply.getText().replace("\u001e", "").trim();
        JsonText.Node root;
        try {
            root = JsonText.parse(text);
        } catch (RuntimeException | StackOverflowError e) {
            // Plain text: examine the full reply.
            return isDenial(text) || FAILURE.matcher(plain(text)).find();
        }
        if (!root.isObject()) {
            return false;
        }
        for (JsonText.Entry entry : root.getEntries()) {
            String key = entry.getKey().toLowerCase(Locale.ROOT);
            JsonText.Node value = entry.getValue();
            String raw = value.getRaw().trim();
            // An HTTP style status of 400 or more.
            if (CODE_KEYS.contains(key) && raw.matches("\"?[45]\\d\\d\"?")) {
                return true;
            }
            if (FLAG_KEYS.contains(key) && "false".equals(raw)) {
                return true;
            }
            if (value.isString() && (RESULT_KEYS.contains(key) || "type".equals(key))) {
                String found = JsonText.string(value);
                // Long text is data. Only a short value states a result.
                if (found.length() <= 80
                        && (isDenial(found) || FAILURE.matcher(plain(found)).find())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static final Set<String> CODE_KEYS =
            Set.of("status", "statuscode", "status_code", "code");

    private static final Set<String> FLAG_KEYS =
            Set.of("ok", "success", "authenticated", "authorized");

    // These fields can give the result as text.
    private static final Set<String> RESULT_KEYS =
            Set.of("status", "result", "message", "msg", "reason", "data");

    /** Returns true when two single values are equal. Numbers can change, such as a time. */
    private static boolean sameValue(JsonText.Node first, JsonText.Node second) {
        return first.getRaw()
                .replaceAll("[0-9]+", "0")
                .equals(second.getRaw().replaceAll("[0-9]+", "0"));
    }

    private static boolean sameShape(JsonText.Node first, JsonText.Node second, int depth) {
        if (first.getKind() != second.getKind() || depth > 20) {
            return false;
        }
        if (first.isArray()) {
            // An empty list after logout means that the server sent no data.
            if (first.getElements().isEmpty() || second.getElements().isEmpty()) {
                return first.getElements().isEmpty() && second.getElements().isEmpty();
            }
            return sameShape(first.getElements().get(0), second.getElements().get(0), depth + 1);
        }
        if (!first.isObject()) {
            return true;
        }
        if (!keys(first).equals(keys(second))) {
            return false;
        }
        for (JsonText.Entry entry : first.getEntries()) {
            JsonText.Node value = entry.getValue();
            JsonText.Node other = second.get(entry.getKey());
            if (STATUS_KEYS.contains(entry.getKey().toLowerCase(java.util.Locale.ROOT))
                    && !value.getRaw().equals(other.getRaw())) {
                return false;
            }
            // A result text such as "unauthorized" must not replace the data.
            if (RESULT_KEYS.contains(entry.getKey().toLowerCase(Locale.ROOT))
                    && !value.isObject()
                    && !value.isArray()
                    && !sameValue(value, other)) {
                return false;
            }
            if (!sameShape(value, other, depth + 1)) {
                return false;
            }
        }
        return true;
    }

    private static Set<String> keys(JsonText.Node node) {
        Set<String> out = new HashSet<>();
        for (JsonText.Entry entry : node.getEntries()) {
            out.add(entry.getKey());
        }
        return out;
    }

    private boolean performLogout(
            HandshakeContext baseline, String logoutUrl, String logoutMethod) {
        if (client != null && client.isUsingNativeTransport()) {
            return performLogoutWithZap(baseline, logoutUrl, logoutMethod);
        }
        try {
            URI target = URI.create(logoutUrl.trim());
            String scheme = target.getScheme();
            if ("wss".equalsIgnoreCase(scheme) || "ws".equalsIgnoreCase(scheme)) {
                target = HandshakeCapture.toHttpUri(target);
            }
            HttpClient.Builder client = HttpClient.newBuilder().connectTimeout(replyTimeout);
            // Use the ZAP proxy, so the target does not see the address of the tester.
            ActiveWsClient.applyZapProxy(client);
            HttpClient http = client.build();
            HttpRequest.Builder builder =
                    HttpRequest.newBuilder(target).timeout(replyTimeout);
            String method =
                    logoutMethod == null || logoutMethod.isBlank()
                            ? "GET"
                            : logoutMethod.trim().toUpperCase(java.util.Locale.ROOT);
            if ("POST".equals(method)) {
                builder.POST(HttpRequest.BodyPublishers.noBody());
            } else if ("DELETE".equals(method)) {
                builder.DELETE();
            } else {
                builder.GET();
            }
            for (Map.Entry<String, String> header : baseline.getHeaders().entrySet()) {
                String name = header.getKey();
                if (name == null) {
                    continue;
                }
                String lower = name.toLowerCase(java.util.Locale.ROOT);
                if (lower.equals("sec-websocket-protocol")
                        || lower.equals("host")
                        || lower.equals("connection")
                        || lower.equals("upgrade")) {
                    continue;
                }
                try {
                    builder.header(name, header.getValue());
                } catch (IllegalArgumentException ignored) {
                    // Skip restricted HTTP headers.
                }
            }
            HttpResponse<String> response =
                    http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            return response.statusCode() >= 200 && response.statusCode() < 400;
        } catch (IOException e) {
            LOGGER.debug("logout request failed: {}", e.getMessage());
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (RuntimeException e) {
            LOGGER.debug("logout request could not be built: {}", e.getMessage());
            return false;
        }
    }

    private boolean performLogoutWithZap(
            HandshakeContext baseline, String logoutUrl, String logoutMethod) {
        HttpSender sender = null;
        try {
            URI target = URI.create(logoutUrl.trim());
            String method =
                    logoutMethod == null || logoutMethod.isBlank()
                            ? "GET"
                            : logoutMethod.trim().toUpperCase(java.util.Locale.ROOT);
            HttpMessage message =
                    ZapHandshakeBuilder.buildHttpMessage(
                            method, target, baseline.getHeaders(), null);
            sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
            sender.setUseGlobalState(false);
            sender.sendAndReceive(message, false);
            int status = message.getResponseHeader().getStatusCode();
            return status >= 200 && status < 400;
        } catch (IOException e) {
            LOGGER.debug("native logout request failed: {}", e.getMessage());
            return false;
        } catch (RuntimeException e) {
            LOGGER.debug("native logout request could not be built: {}", e.getMessage());
            return false;
        } finally {
            if (sender != null) {
                try {
                    sender.shutdown();
                } catch (RuntimeException ignored) {
                    // Shutdown is best effort.
                }
            }
        }
    }

    private static String clip(String text) {
        if (text == null) {
            return "";
        }
        return text.length() > 150 ? text.substring(0, 150) : text;
    }
}
