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

import com.crimsonwall.crimsonwebsocket.model.Confidence;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Runs the Cross-Site WebSocket Hijacking and handshake check matrix.
 *
 * <p>Each variant opens a fresh connection with one unsafe change: a forged Origin, no Origin,
 * no session credentials, or a downgraded scheme. A check fails when the server accepts the
 * unsafe variant. A safe server rejects it, and this checker emits no finding for that variant.
 */
public final class CswshChecker {

    /** Origin used for the forged-origin variant. Not a real site. */
    public static final String FORGED_ORIGIN = "https://crimson-attacker.crimsonwall.com";

    private final ActiveWsClient client;

    /**
     * Creates a checker.
     *
     * @param client the active client used to open each test connection
     */
    public CswshChecker(ActiveWsClient client) {
        this.client = client;
    }

    /**
     * Runs the full matrix against one baseline handshake.
     *
     * @param baseline a handshake context built from the captured session
     * @param channelId channel id the baseline was captured on, or -1 when unknown
     * @return a finding for each unsafe accept; empty when the server rejected every variant
     */
    public List<Finding> run(HandshakeContext baseline, int channelId) {
        List<Finding> findings = new ArrayList<>();
        for (HandshakeMatrixRow row : runMatrix(baseline, channelId)) {
            if (row.getFinding() != null) {
                findings.add(row.getFinding());
            }
        }
        return findings;
    }

    /**
     * Runs the full matrix and returns one row for every variant with its verdict.
     *
     * @param baseline a handshake context built from the captured session
     * @param channelId channel id the baseline was captured on, or -1 when unknown
     * @return one row for each tested variant
     */
    public List<HandshakeMatrixRow> runMatrix(HandshakeContext baseline, int channelId) {
        return runMatrix(baseline, channelId, null);
    }

    /**
     * Runs the matrix with an optional baseline outcome that was already checked by the caller.
     *
     * @param baseline a handshake context built from the captured session
     * @param channelId channel id the baseline was captured on, or -1 when unknown
     * @param knownControl an accepted/refused baseline outcome, or null to open one here
     * @return one row for each tested variant
     */
    public List<HandshakeMatrixRow> runMatrix(
            HandshakeContext baseline, int channelId, ConnectionOutcome knownControl) {
        List<HandshakeMatrixRow> rows = new ArrayList<>();
        ConnectionOutcome control =
                knownControl == null ? client.attempt(baseline) : knownControl;
        if (!control.isAccepted()) {
            String detail = "Baseline failed: " + control.describe();
            rows.add(
                    new HandshakeMatrixRow(
                            "forged-origin",
                            HandshakeMatrixRow.Verdict.INCONCLUSIVE,
                            detail,
                            control.getStatusCode(),
                            null));
            rows.add(
                    new HandshakeMatrixRow(
                            "missing-origin",
                            HandshakeMatrixRow.Verdict.INCONCLUSIVE,
                            detail,
                            control.getStatusCode(),
                            null));
            if (baseline != null && baseline.hasCredentials()) {
                rows.add(
                        new HandshakeMatrixRow(
                                "missing-credentials",
                                HandshakeMatrixRow.Verdict.INCONCLUSIVE,
                                detail,
                                control.getStatusCode(),
                                null));
            }
            if (baseline != null
                    && baseline.getUri() != null
                    && "wss".equalsIgnoreCase(baseline.getUri().getScheme())) {
                rows.add(
                        new HandshakeMatrixRow(
                                "downgraded-scheme",
                                HandshakeMatrixRow.Verdict.INCONCLUSIVE,
                                detail,
                                control.getStatusCode(),
                                null));
            }
            return rows;
        }
        control.close();
        checkForgedOrigin(baseline, channelId, rows);
        checkMissingOrigin(baseline, channelId, rows);
        checkMissingCredentials(baseline, channelId, rows);
        checkDowngradedScheme(baseline, channelId, rows);
        return rows;
    }

    private void checkForgedOrigin(
            HandshakeContext baseline, int channelId, List<HandshakeMatrixRow> rows) {
        HandshakeContext variant = baseline.withOrigin(FORGED_ORIGIN);
        ConnectionOutcome outcome = client.attempt(variant);
        outcome.close();
        if (!outcome.isAccepted()) {
            rows.add(rowFor("forged-origin", outcome, null));
            return;
        }
        boolean browserCredentials = hasCookiesOrHttpAuth(baseline);
        Severity severity = browserCredentials ? Severity.HIGH : Severity.LOW;
        Confidence confidence = browserCredentials ? Confidence.HIGH : Confidence.MEDIUM;
        String description =
                browserCredentials
                        ? "The server completed the handshake with Origin set to "
                                + FORGED_ORIGIN
                                + ". A page on another site can open this socket from a victim's"
                                + " browser and use the credentials the browser sends. This is"
                                + " Cross-Site WebSocket Hijacking."
                        : "The server completed the handshake with Origin set to "
                                + FORGED_ORIGIN
                                + ", but the handshake carried no cookie or HTTP authorization."
                                + " Cross-site hijacking needs credentials that a browser sends"
                                + " automatically, so this is informational unless the socket uses"
                                + " another browser credential.";
        Finding finding =
                Finding.builder("cswsh-forged-origin", severity)
                        .confidence(confidence)
                        .title("WebSocket handshake accepted a forged Origin header")
                        .description(description)
                        .channelId(channelId)
                        .evidence("Origin: " + FORGED_ORIGIN + "; " + credentialSummary(baseline))
                        .cwe(346)
                        .wascId(20)
                        .uri(baseline.getUri() == null ? null : baseline.getUri().toString())
                        .requestHeaders(baseline.getHeaders())
                        .origin(FORGED_ORIGIN)
                        .attack("Origin: " + FORGED_ORIGIN)
                        .build();
        rows.add(
                new HandshakeMatrixRow(
                        "forged-origin",
                        HandshakeMatrixRow.Verdict.VULNERABLE,
                        outcome.describe(),
                        101,
                        finding));
    }

    private void checkMissingOrigin(
            HandshakeContext baseline, int channelId, List<HandshakeMatrixRow> rows) {
        HandshakeContext variant = baseline.withOrigin(null);
        ConnectionOutcome outcome = client.attempt(variant);
        outcome.close();
        if (!outcome.isAccepted()) {
            rows.add(rowFor("missing-origin", outcome, null));
            return;
        }
        // A browser always sends Origin, so an absent Origin is not a hijack path by itself.
        Finding finding =
                Finding.builder("cswsh-missing-origin", Severity.INFO)
                        .confidence(Confidence.LOW)
                        .title("WebSocket handshake accepted with no Origin header")
                        .description(
                                "The server completed the handshake with no Origin header sent."
                                        + " A browser always sends an Origin header, so this is"
                                        + " only a hardening observation for non-browser clients.")
                        .channelId(channelId)
                        .evidence("Origin header: absent")
                        .cwe(346)
                        .wascId(20)
                        .uri(baseline.getUri() == null ? null : baseline.getUri().toString())
                        .requestHeaders(baseline.getHeaders())
                        .build();
        rows.add(
                new HandshakeMatrixRow(
                        "missing-origin",
                        HandshakeMatrixRow.Verdict.VULNERABLE,
                        outcome.describe(),
                        101,
                        finding));
    }

    private void checkMissingCredentials(
            HandshakeContext baseline, int channelId, List<HandshakeMatrixRow> rows) {
        if (!baseline.hasCredentials()) {
            return;
        }
        HandshakeContext variant = baseline.withoutCredentials();
        ConnectionOutcome outcome = client.attempt(variant);
        outcome.close();
        if (!outcome.isAccepted()) {
            rows.add(rowFor("missing-credentials", outcome, null));
            return;
        }
        // The server can authenticate with the first frame. The status 101 alone is weak proof.
        Finding finding =
                Finding.builder("cswsh-missing-credentials", Severity.INFO)
                        .confidence(Confidence.LOW)
                        .title("WebSocket handshake accepted with no session credentials")
                        .description(
                                "The server completed the handshake with no cookie and no token"
                                        + " sent. An unauthenticated client can open this socket."
                                        + " The server can still require authentication in a"
                                        + " frame. Check this before you report it.")
                        .channelId(channelId)
                        .evidence("Session headers and URL credentials: absent")
                        .cwe(306)
                        .wascId(1)
                        .uri(baseline.getUri() == null ? null : baseline.getUri().toString())
                        .requestHeaders(baseline.getHeaders())
                        .build();
        rows.add(
                new HandshakeMatrixRow(
                        "missing-credentials",
                        HandshakeMatrixRow.Verdict.VULNERABLE,
                        outcome.describe(),
                        101,
                        finding));
    }

    private void checkDowngradedScheme(
            HandshakeContext baseline, int channelId, List<HandshakeMatrixRow> rows) {
        URI uri = baseline.getUri();
        if (uri == null || !"wss".equalsIgnoreCase(uri.getScheme())) {
            return;
        }
        int originalPort = uri.getPort() == -1 ? 443 : uri.getPort();
        HandshakeContext samePort = baseline.withScheme("ws");
        ConnectionOutcome first = client.attempt(samePort);
        first.close();
        ConnectionOutcome second = null;
        if (80 != originalPort) {
            HandshakeContext port80 = baseline.withSchemeAndPort("ws", 80);
            second = client.attempt(port80);
            second.close();
        }
        boolean firstAccepted = first.isAccepted();
        boolean secondAccepted = second != null && second.isAccepted();
        if (firstAccepted || secondAccepted) {
            int acceptedPort = firstAccepted ? originalPort : 80;
            Finding finding =
                    Finding.builder("cswsh-downgraded-scheme", Severity.HIGH)
                            .confidence(Confidence.HIGH)
                            .title("WebSocket handshake accepted over a downgraded ws:// scheme")
                            .description(
                                    "The server completed the handshake over ws:// for a channel"
                                            + " that normally uses wss://. Frames on this"
                                            + " connection travel in clear text.")
                            .channelId(channelId)
                            .evidence("Scheme: ws on port " + acceptedPort + ", originally wss")
                            .cwe(319)
                            .wascId(4)
                            .uri(uri.toString())
                            .requestHeaders(baseline.getHeaders())
                            .build();
            rows.add(
                    new HandshakeMatrixRow(
                            "downgraded-scheme",
                            HandshakeMatrixRow.Verdict.VULNERABLE,
                            "Accepted on ws port " + acceptedPort,
                            101,
                            finding));
            return;
        }
        boolean anyError = first.isError() || (second != null && second.isError());
        String detail =
                second == null
                        ? first.describe()
                        : "port " + originalPort + ": " + first.describe() + "; port 80: "
                                + second.describe();
        rows.add(
                new HandshakeMatrixRow(
                        "downgraded-scheme",
                        anyError
                                ? HandshakeMatrixRow.Verdict.INCONCLUSIVE
                                : HandshakeMatrixRow.Verdict.NOT_VULNERABLE,
                        detail,
                        anyError ? -1 : first.getStatusCode(),
                        null));
    }

    private static HandshakeMatrixRow rowFor(
            String variant, ConnectionOutcome outcome, Finding finding) {
        HandshakeMatrixRow.Verdict verdict =
                outcome.isRefused()
                        ? HandshakeMatrixRow.Verdict.NOT_VULNERABLE
                        : HandshakeMatrixRow.Verdict.INCONCLUSIVE;
        return new HandshakeMatrixRow(
                variant, verdict, outcome.describe(), outcome.getStatusCode(), finding);
    }

    private static boolean hasCookiesOrHttpAuth(HandshakeContext baseline) {
        for (String name : baseline.getHeaders().keySet()) {
            if (name == null) {
                continue;
            }
            String lower = name.toLowerCase(Locale.ROOT);
            if ((lower.equals("cookie") || lower.equals("authorization"))
                    && !baseline.getHeaders().get(name).isBlank()) {
                return true;
            }
        }
        return false;
    }

    private static String credentialSummary(HandshakeContext baseline) {
        boolean cookie = false;
        boolean auth = false;
        for (String name : baseline.getHeaders().keySet()) {
            if (name == null) {
                continue;
            }
            String lower = name.toLowerCase(Locale.ROOT);
            if (lower.equals("cookie") && !baseline.getHeaders().get(name).isBlank()) {
                cookie = true;
            } else if (lower.equals("authorization")
                    && !baseline.getHeaders().get(name).isBlank()) {
                auth = true;
            }
        }
        StringBuilder out = new StringBuilder("credentials: ");
        if (cookie) {
            out.append("Cookie");
            String sameSite = baseline.getSameSite();
            out.append("; SameSite: ")
                    .append(sameSite == null || sameSite.isBlank() ? "not recorded" : sameSite);
        }
        if (auth) {
            if (cookie) {
                out.append(", ");
            }
            out.append("Authorization; SameSite: n/a");
        }
        if (!cookie && !auth) {
            out.append("none; SameSite: n/a");
        }
        return out.toString();
    }
}
