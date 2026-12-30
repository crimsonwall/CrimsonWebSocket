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
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.model.Finding;
import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Tests the CSWSH and handshake matrix against a local in-test WebSocket server. */
class CswshCheckerTest {

    private static final String LEGITIMATE_ORIGIN = "https://crimsonwall.com";
    private static final String SESSION_COOKIE = "session=CW-SESSION-TOKEN";

    @Test
    void unsafeServerThatAcceptsEverythingProducesAFindingPerVariant() throws IOException {
        try (TestWebSocketServer server = new TestWebSocketServer((origin, cookie) -> true)) {
            HandshakeContext baseline = baselineContext(server.getPort());
            CswshChecker checker = new CswshChecker(new ActiveWsClient());

            List<Finding> findings = checker.run(baseline, 7);

            assertEquals(3, findings.size());
            assertTrue(findings.stream().anyMatch(f -> f.getCheckId().equals("cswsh-forged-origin")));
            assertTrue(findings.stream().anyMatch(f -> f.getCheckId().equals("cswsh-missing-origin")));
            assertTrue(
                    findings.stream().anyMatch(f -> f.getCheckId().equals("cswsh-missing-credentials")));
            findings.forEach(f -> assertEquals(7, f.getChannelId()));
        }
    }

    @Test
    void safeServerThatChecksOriginAndCookieProducesNoFinding() throws IOException {
        TestWebSocketServer.Policy policy =
                (origin, cookie) -> LEGITIMATE_ORIGIN.equals(origin) && SESSION_COOKIE.equals(cookie);
        try (TestWebSocketServer server = new TestWebSocketServer(policy)) {
            HandshakeContext baseline = baselineContext(server.getPort());
            CswshChecker checker = new CswshChecker(new ActiveWsClient());

            List<Finding> findings = checker.run(baseline, 7);

            assertEquals(0, findings.size());
        }
    }

    private static HandshakeContext baselineContext(int port) {
        URI uri = URI.create("ws://localhost:" + port + "/ws");
        return new HandshakeContext(uri, Map.of("Cookie", SESSION_COOKIE), LEGITIMATE_ORIGIN);
    }
}
