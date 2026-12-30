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
package com.crimsonwall.crimsonwebsocket;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RuleStoreAndDropTest {

    @Test
    void dropRuleMatchesAndDoesNotMutateOtherFrames() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"d\",\"match\":{\"jsonField\":\"type\",\"jsonValue\":\"ping\"},"
                        + "\"action\":{\"type\":\"drop\"}}]");
        assertTrue(engine.shouldDrop("{\"type\":\"ping\"}", 1, "c2s", 1));
        assertFalse(engine.shouldDrop("{\"type\":\"data\"}", 1, "c2s", 1));
        assertEquals(
                "{\"type\":\"ping\"}",
                engine.apply("{\"type\":\"ping\"}", 1, "c2s", 1).getPayload());
        assertEquals(1, engine.status().get(0).getSeen());
    }

    @Test
    void rulesRoundTripThroughDisk(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("rules.json");
        RuleEngine first = new RuleEngine();
        first.setFromJson(
                "[{\"id\":\"r1\",\"action\":{\"type\":\"append\",\"value\":\"!\"}}]");
        RuleStore.save(first, file);
        assertTrue(Files.exists(file));
        RuleEngine loaded = new RuleEngine();
        RuleStore.loadInto(loaded, file);
        assertEquals(1, loaded.size());
        assertEquals("x!", loaded.apply("x", 1, "c2s", 1).getPayload());
        RuleStore.clear(file);
        assertFalse(Files.exists(file));
    }
}
