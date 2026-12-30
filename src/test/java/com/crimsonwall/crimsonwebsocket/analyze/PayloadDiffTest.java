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
package com.crimsonwall.crimsonwebsocket.analyze;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class PayloadDiffTest {

    @Test
    void equalPayloadsShowNoChange() {
        assertEquals("(no change)", PayloadDiff.diff("a", "a"));
    }

    @Test
    void singleLineShowsChangedSpan() {
        String out = PayloadDiff.diff("{\"a\":\"CW-1\"}", "{\"a\":\"CW-2\"}");

        assertTrue(out.contains("~ changed at 9: [1] -> [2]"), out);
    }

    @Test
    void multiLineShowsAddedAndRemovedLines() {
        String out = PayloadDiff.diff("a\nb\nc", "a\nx\nc");

        assertTrue(out.contains("- b"));
        assertTrue(out.contains("+ x"));
        assertTrue(out.contains("  a"));
    }
}
