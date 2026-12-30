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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.active.HandshakeCapture;
import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioOptions;
import java.io.IOException;
import java.net.URI;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ScenarioJobSupportTest {

    @Test
    void blankProfileLoadsBundledDefault() throws IOException {
        assertEquals("owasp-default", ScenarioJobSupport.loadProfile(null).getName());
        assertEquals("owasp-default", ScenarioJobSupport.loadProfile("  ").getName());
    }

    @Test
    void traversalProfileIsRejected() {
        assertThrows(
                IllegalArgumentException.class,
                () -> ScenarioJobSupport.loadProfile("../crimson-outside.json"));
    }

    @Test
    void defaultOptionsRunChecksAndKeepConsentClosed() {
        ScenarioOptions options =
                ScenarioJobSupport.buildOptions(null, null, null, null, null, null, null);
        assertTrue(options.isRunCswsh());
        assertTrue(options.isRunTransport());
        assertTrue(options.isRunAuthReplay());
        assertFalse(options.isSensitiveDataExpected());
        assertFalse(options.getConsentGate().isDestructiveAllowed());
        assertEquals("Cookie", options.getCredentialHeader());
    }

    @Test
    void explicitValuesOverrideDefaults() {
        ScenarioOptions options =
                ScenarioJobSupport.buildOptions(
                        false, true, false, true, true, "Authorization", "CW-FOREIGN");
        assertFalse(options.isRunCswsh());
        assertFalse(options.isRunAuthReplay());
        assertTrue(options.isSensitiveDataExpected());
        assertTrue(options.getConsentGate().isDestructiveAllowed());
        assertEquals("Authorization", options.getCredentialHeader());
    }

    @Test
    void mergeKeepsCapturedValuesAndAppliesOverrides() {
        HandshakeContext captured =
                new HandshakeContext(
                        URI.create("wss://crimsonwall.com/ws"),
                        Map.of("Cookie", "session=CW-A"),
                        "https://crimsonwall.com");

        HandshakeContext same = HandshakeCapture.merge(captured, null, null, null, null);
        assertEquals("wss://crimsonwall.com/ws", same.getUri().toString());
        assertEquals("session=CW-A", same.getHeaders().get("Cookie"));
        assertEquals("https://crimsonwall.com", same.getOrigin());

        HandshakeContext changed =
                HandshakeCapture.merge(
                        captured, "wss://crimsonwall.com/other", "https://crimson.test", "Cookie", "session=CW-B");
        assertEquals("wss://crimsonwall.com/other", changed.getUri().toString());
        assertEquals("session=CW-B", changed.getHeaders().get("Cookie"));
        assertEquals("https://crimson.test", changed.getOrigin());
    }

    @Test
    void mergeWithoutAnyUriGivesNull() {
        assertNull(HandshakeCapture.merge(null, " ", null, null, null));
        assertNotNull(HandshakeCapture.merge(null, "wss://crimsonwall.com/ws", null, null, null));
    }
}
