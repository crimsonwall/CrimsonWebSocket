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
package com.crimsonwall.crimsonwebsocket.mutation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class MutationEngineTest {

    private static final String TEMPLATE = "{\"id\":1,\"q\":\"base\",\"nested\":{\"v\":2}}";

    @Test
    void appliesAllStructuralMutationsAtPath() {
        assertTrue(MutationEngine.mutate(TEMPLATE, "q", MutationMode.TYPE_CONFUSION).contains("\"q\":12345"));
        assertFalse(MutationEngine.mutate(TEMPLATE, "q", MutationMode.REMOVE_FIELD).contains("\"q\""));
        assertTrue(MutationEngine.mutate(TEMPLATE, "q", MutationMode.NULL_VALUE).contains("\"q\":null"));
        String added = MutationEngine.mutate(TEMPLATE, "q", MutationMode.ADD_FIELD);
        assertTrue(added.contains("\"cwExtra\":\"CW-EXTRA\""), added);
        String duplicated = MutationEngine.mutate(TEMPLATE, "q", MutationMode.DUPLICATE_KEY);
        assertEquals(2, duplicated.split("\"q\":\"base\"", -1).length - 1, duplicated);
    }

    @Test
    void mutatesInsideProtocolFramedPayload() {
        String socket = "42[\"event\",{\"id\":7,\"text\":\"hello\"}]";
        String mutated = MutationEngine.mutate(socket, "text", MutationMode.TYPE_CONFUSION);
        assertTrue(mutated.startsWith("42[\"event\","), mutated);
        assertTrue(mutated.contains("\"text\":12345"), mutated);
    }

    @Test
    void autoSelectsFirstNonControlScalarField() {
        assertEquals("q", MutationEngine.firstScalarPath(TEMPLATE));
        String mutated = MutationEngine.mutate(TEMPLATE, MutationMode.NULL_VALUE);
        assertTrue(mutated.contains("\"q\":null"), mutated);
        assertEquals(
                List.of("id", "q", "nested.v"),
                MutationEngine.scalarPaths(TEMPLATE));
    }

    @Test
    void rejectsNonJsonOrMissingPath() {
        assertNull(MutationEngine.mutate("plain text", MutationMode.NULL_VALUE));
        assertNull(MutationEngine.mutate(TEMPLATE, "missing", MutationMode.REMOVE_FIELD));
        assertNull(MutationEngine.mutate(TEMPLATE, "q", null));
    }

    @Test
    void addFieldConvertsArrayScalarElementToObject() {
        String mutated =
                MutationEngine.mutate(
                        "{\"items\":[\"base\"]}",
                        "items[0]",
                        MutationMode.ADD_FIELD);
        assertTrue(mutated.contains("\"items\":[{\"cwExtra\":\"CW-EXTRA\"}]"), mutated);
    }
}
