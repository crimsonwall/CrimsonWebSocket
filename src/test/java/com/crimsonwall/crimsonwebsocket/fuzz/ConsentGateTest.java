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
package com.crimsonwall.crimsonwebsocket.fuzz;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** Tests that the consent gate refuses a destructive run when consent is off. */
class ConsentGateTest {

    @Test
    void closedGateRefusesADestructiveTest() {
        ConsentGate gate = ConsentGate.closed();
        assertFalse(gate.isDestructiveAllowed());
        assertThrows(IllegalStateException.class, () -> gate.requireConsent("frame-flood"));
    }

    @Test
    void openGateAllowsADestructiveTest() {
        ConsentGate gate = new ConsentGate(true);
        assertTrue(gate.isDestructiveAllowed());
        assertDoesNotThrow(() -> gate.requireConsent("frame-flood"));
    }

    @Test
    void defaultConstructedGateDoesNotAccidentallyOpen() {
        ConsentGate gate = new ConsentGate(false);
        assertThrows(IllegalStateException.class, () -> gate.requireConsent("oversized-frame"));
    }
}
