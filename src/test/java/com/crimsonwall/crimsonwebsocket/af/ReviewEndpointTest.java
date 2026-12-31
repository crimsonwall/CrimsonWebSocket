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
package com.crimsonwall.crimsonwebsocket.af;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import java.net.URI;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Captured frames must stay with their endpoint. */
class ReviewEndpointTest {

    private static HandshakeContext at(String uri) {
        return new HandshakeContext(URI.create(uri), Map.of(), null);
    }

    @Test
    void capturedFramesAreOnlyForTheCapturedEndpoint() {
        HandshakeContext captured = at("wss://app.crimsonwall.com/ws");
        assertTrue(ScenarioAutomationJob.mayUseCapturedFrames(captured, captured));
        assertFalse(
                ScenarioAutomationJob.mayUseCapturedFrames(
                        captured, at("wss://other.crimsonwall.com/ws")));
        assertFalse(ScenarioAutomationJob.mayUseCapturedFrames(null, captured));
    }
}
