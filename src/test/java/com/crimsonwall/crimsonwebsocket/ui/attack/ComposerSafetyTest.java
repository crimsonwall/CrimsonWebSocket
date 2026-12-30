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
package com.crimsonwall.crimsonwebsocket.ui.attack;

import static org.junit.jupiter.api.Assertions.assertThrows;

import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import com.crimsonwall.crimsonwebsocket.active.SafetyGate;
import java.net.URI;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.control.Control;

/** A new composer session must pass the safety check. */
class ComposerSafetyTest {

    @Test
    void safeModeRefusesANewSession() {
        SafetyGate gate = new SafetyGate(() -> Control.Mode.safe, url -> true);
        HandshakeContext baseline =
                new HandshakeContext(URI.create("ws://localhost:1/ws"), Map.of(), null);
        assertThrows(
                IllegalStateException.class,
                () -> ComposerPanel.openFresh(gate, baseline, false));
    }
}
