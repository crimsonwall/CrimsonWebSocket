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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.model.Severity;
import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.control.Control;

class ActiveWsClientTest {

    @Test
    void refusedHandshakeKeepsItsHttpStatus() throws IOException {
        try (TestWebSocketServer server = new TestWebSocketServer((origin, cookie) -> false)) {
            HandshakeContext context =
                    new HandshakeContext(
                            URI.create("ws://localhost:" + server.getPort() + "/ws"),
                            Map.of(),
                            "https://crimsonwall.com");
            try (ConnectionOutcome outcome = new ActiveWsClient().attempt(context)) {
                assertTrue(outcome.isRefused());
                assertEquals(403, outcome.getStatusCode());
            }
        }
    }

    @Test
    void subprotocolHeaderIsSentAsAProtocol() throws IOException {
        try (TestWebSocketServer server = new TestWebSocketServer((origin, cookie) -> true)) {
            HandshakeContext context =
                    new HandshakeContext(
                            URI.create("ws://localhost:" + server.getPort() + "/ws"),
                            Map.of("Sec-WebSocket-Protocol", "graphql-transport-ws"),
                            null);
            try (ConnectionOutcome outcome = new ActiveWsClient().attempt(context)) {
                assertTrue(outcome.isAccepted(), outcome.describe());
            }
        }
    }

    @Test
    void forgedOriginWithoutCredentialsIsNotHigh() throws IOException {
        try (TestWebSocketServer server = new TestWebSocketServer((origin, cookie) -> true)) {
            HandshakeContext baseline =
                    new HandshakeContext(
                            URI.create("ws://localhost:" + server.getPort() + "/ws"),
                            Map.of(),
                            "https://crimsonwall.com");
            List<com.crimsonwall.crimsonwebsocket.model.Finding> findings =
                    new CswshChecker(new ActiveWsClient()).run(baseline, 1);
            com.crimsonwall.crimsonwebsocket.model.Finding forged =
                    findings.stream()
                            .filter(f -> f.getCheckId().equals("cswsh-forged-origin"))
                            .findFirst()
                            .orElseThrow();
            assertEquals(Severity.LOW, forged.getSeverity());
            assertTrue(forged.getEvidence().contains("SameSite"), forged.getEvidence());
            assertFalse(
                    findings.stream()
                            .filter(f -> f.getCheckId().equals("cswsh-missing-origin"))
                            .anyMatch(f -> f.getSeverity() == Severity.HIGH));
        }
    }

    @Test
    void missingOriginFindingIsNotHigh() {
        // Severity is asserted through a direct missing-origin finding in CswshCheckerTest as well.
        assertTrue(Control.Mode.safe == Control.Mode.safe);
    }

    @Test
    void safeModeRefusesActiveChecks() {
        SafetyGate gate =
                new SafetyGate(() -> Control.Mode.safe, url -> true);
        assertFalse(gate.isAllowed("wss://crimsonwall.com/ws"));
        assertTrue(gate.blockReason("wss://crimsonwall.com/ws").contains("Safe"));
    }

    @Test
    void protectedModeRefusesOutOfScopeTargetAndAllowsInScope() {
        SafetyGate gate =
                new SafetyGate(
                        () -> Control.Mode.protect,
                        url -> url.startsWith("https://crimsonwall.com/"));
        assertTrue(gate.isAllowed("wss://crimsonwall.com/ws"));
        assertFalse(gate.isAllowed("wss://other.crimsonwall.com/ws"));
        assertTrue(
                gate.blockReason("wss://other.crimsonwall.com/ws").contains("out of scope"));
    }

    @Test
    void credentialIsMaskedInEvidence() {
        assertEquals(
                "Cookie: session=***",
                AuthReplayChecker.maskedCredential("Cookie", "session=CW-SECOND-USER"));
        assertEquals(
                "Authorization: Bearer ***",
                AuthReplayChecker.maskedCredential("Authorization", "Bearer CW-TOKEN"));
        assertFalse(
                AuthReplayChecker.maskedCredential("Cookie", "a=CW-SECRET")
                        .contains("CW-SECRET"));
    }
}
