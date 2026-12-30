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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ReplayPolicyTest {

    @Test
    void writeFramesAreDetected() {
        assertTrue(AuthReplayChecker.isWriteFrame("{\"type\":\"updateUser\",\"id\":1}"));
        assertTrue(AuthReplayChecker.isWriteFrame("{\"op\":\"delete\",\"id\":1}"));
        assertTrue(AuthReplayChecker.isWriteFrame("SEND\ndestination:/queue/a\n\nhello"));
        assertFalse(AuthReplayChecker.isWriteFrame("{\"type\":\"getUser\",\"id\":1}"));
        assertFalse(AuthReplayChecker.isWriteFrame("hello"));
    }

    @Test
    void idsAreChangedInForeignReplayPayload() {
        String changed = AuthReplayChecker.mutateIds("{\"id\":1,\"userId\":\"CW-A\",\"name\":\"x\"}");
        assertTrue(changed.contains("\"id\":2"), changed);
        assertTrue(changed.contains("\"name\":\"x\""), changed);
        assertFalse(changed.contains("CW-A"), changed);
    }

    @Test
    void genericAcknowledgementIsNotABypass() {
        assertTrue(AuthReplayChecker.isGenericAck(Reply.text("{\"ok\":true}", 1)));
        assertTrue(AuthReplayChecker.isGenericAck(Reply.text("ok", 1)));
        assertFalse(AuthReplayChecker.isGenericAck(Reply.text("{\"user\":\"alice\"}", 1)));
    }

    @Test
    void credentialsInPathAreNotStrippedButMatrixParamsAre() {
        HandshakeContext context =
                new HandshakeContext(
                        URI.create("wss://api.crimsonwall.com/api/session/connect;jsessionid=CW-1?room=1&access_token=CW-T"),
                        Map.of("Cookie", "a=b"),
                        null);
        HandshakeContext cleaned = context.withoutCredentials();
        assertTrue(
                cleaned.getUri()
                        .toString()
                        .startsWith("wss://api.crimsonwall.com/api/session/connect?room=1"),
                cleaned.getUri().toString());
        assertFalse(cleaned.getUri().toString().contains("CW-T"));
        assertFalse(cleaned.getUri().toString().contains("CW-1"));
        assertFalse(cleaned.hasCredentials());
    }
}
