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
package com.crimsonwall.crimsonwebsocket.ui.analyze;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.crimsonwall.crimsonwebsocket.RuleEngine;
import java.util.List;
import org.junit.jupiter.api.Test;

class RuleJsonTest {

    @Test
    void jsonRoundTripKeepsRuleFields() {
        String json =
                "[{\"id\":\"crimson-r1\",\"match\":{\"direction\":\"c2s\",\"opcode\":1,"
                        + "\"jsonField\":\"type\",\"jsonValue\":\"open\"},"
                        + "\"action\":{\"type\":\"setJson\",\"path\":\"token\",\"value\":\"CW-1\"}}]";

        List<String[]> rows = RuleJson.fromJson(json);
        String back = RuleJson.toJson(rows);

        assertEquals(1, rows.size());
        assertEquals("crimson-r1", rows.get(0)[0]);
        assertEquals("1", rows.get(0)[2]);
        assertEquals("setJson", rows.get(0)[8]);
        RuleEngine engine = new RuleEngine();
        assertEquals(1, engine.setFromJson(back));
        assertEquals(
                "{\"type\":\"open\",\"token\":\"CW-1\"}",
                engine.apply("{\"type\":\"open\"}", 1, "c2s", 1).getPayload());
    }

    @Test
    void badNumberIsRejected() {
        String[] row = new String[RuleJson.COLUMNS.length];
        java.util.Arrays.fill(row, "");
        row[2] = "abc";

        assertThrows(IllegalArgumentException.class, () -> RuleJson.toJson(java.util.Collections.singletonList(row)));
    }

    @Test
    void removeJsonAndRawJsonRoundTrip() {
        String json =
                "[{\"id\":\"crimson-r2\",\"action\":{\"type\":\"setJson\","
                        + "\"path\":\"enabled\",\"value\":\"true\",\"rawJson\":true}}]";
        List<String[]> rows = RuleJson.fromJson(json);
        String back = RuleJson.toJson(rows);
        RuleEngine engine = new RuleEngine();
        assertEquals(1, engine.setFromJson(back));
        assertEquals(
                "{\"enabled\":true}",
                engine.apply("{\"enabled\":false}", 1, "c2s", 1).getPayload());
    }

    @Test
    void regexThatLooksLikeAJsonArrayRoundTripsUnchanged() {
        String[] row = new String[RuleJson.COLUMNS.length];
        java.util.Arrays.fill(row, "");
        row[6] = "[0-9]";
        row[8] = "append";
        row[10] = "!";
        List<String[]> rows =
                RuleJson.fromJson(
                        RuleJson.toJson(java.util.Collections.singletonList(row)));
        assertEquals("[0-9]", rows.get(0)[6]);
    }
}
