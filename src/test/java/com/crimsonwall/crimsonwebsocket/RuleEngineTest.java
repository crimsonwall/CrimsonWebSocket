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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class RuleEngineTest {

    @Test
    void setJsonChangesMatchingFrame() {
        RuleEngine engine = new RuleEngine();
        int loaded =
                engine.setFromJson(
                        "[{\"id\":\"r1\",\"match\":{\"direction\":\"c2s\",\"jsonField\":\"type\","
                                + "\"jsonValue\":\"set\"},\"action\":{\"type\":\"setJson\","
                                + "\"path\":\"objectId\",\"value\":\"OTHER\"}}]");
        assertEquals(1, loaded);

        RuleEngine.Applied applied =
                engine.apply("{\"type\":\"set\",\"objectId\":\"A1\"}", 21, "c2s", 1);
        assertTrue(applied.isChanged());
        assertTrue(applied.getPayload().contains("\"objectId\":\"OTHER\""));
    }

    @Test
    void setJsonWritesNestedPath() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(rule("a.b", "CW-NEW"));
        RuleEngine.Applied applied = engine.apply("{\"type\":\"set\",\"a\":{\"b\":\"old\"}}", 1, "c2s", 1);
        assertTrue(applied.isChanged());
        assertTrue(applied.getPayload().contains("\"a\":{\"b\":\"CW-NEW\"}"), applied.getPayload());
    }

    @Test
    void setJsonCreatesMissingNestedPath() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(rule("a.b.c", "CW-DEEP"));
        RuleEngine.Applied applied = engine.apply("{\"type\":\"set\"}", 1, "c2s", 1);
        assertTrue(applied.isChanged());
        assertTrue(
                applied.getPayload().contains("\"a\":{\"b\":{\"c\":\"CW-DEEP\"}}"),
                applied.getPayload());
    }

    @Test
    void setJsonKeepsSiblingsOfThreeLevelPath() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(rule("a.b.c", "CW-DEEP"));
        RuleEngine.Applied applied =
                engine.apply(
                        "{\"type\":\"set\",\"a\":{\"b\":{\"c\":\"old\",\"d\":\"keep\"}}}",
                        1,
                        "c2s",
                        1);
        assertTrue(applied.getPayload().contains("\"c\":\"CW-DEEP\""), applied.getPayload());
        assertTrue(applied.getPayload().contains("\"d\":\"keep\""), applied.getPayload());
    }

    private static String rule(String path, String value) {
        return "[{\"id\":\"r\",\"match\":{\"direction\":\"c2s\",\"jsonField\":\"type\","
                + "\"jsonValue\":\"set\"},\"action\":{\"type\":\"setJson\",\"path\":\""
                + path
                + "\",\"value\":\""
                + value
                + "\"}}]";
    }

    @Test
    void directionMismatchLeavesFrameAlone() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"match\":{\"direction\":\"s2c\"},"
                        + "\"action\":{\"type\":\"prefix\",\"value\":\"X\"}}]");

        RuleEngine.Applied applied = engine.apply("body", 1, "c2s", 1);
        assertFalse(applied.isChanged());
        assertEquals("body", applied.getPayload());
    }

    @Test
    void regexReplaceAndCount() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"match\":{\"regex\":\"A1\",\"count\":1},"
                        + "\"action\":{\"type\":\"regexReplace\",\"pattern\":\"A1\","
                        + "\"replacement\":\"OTHER\"}}]");

        RuleEngine.Applied first = engine.apply("object A1", 1, "c2s", 1);
        assertTrue(first.isChanged());
        assertEquals("object OTHER", first.getPayload());

        RuleEngine.Applied second = engine.apply("object A1", 1, "c2s", 1);
        assertFalse(second.isChanged());
    }

    @Test
    void prefixAndAppend() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"p\",\"action\":{\"type\":\"prefix\",\"value\":\"<\"}},"
                        + "{\"id\":\"a\",\"action\":{\"type\":\"append\",\"value\":\">\"}}]");

        RuleEngine.Applied applied = engine.apply("body", 1, "c2s", 1);
        assertTrue(applied.isChanged());
        assertEquals("<body>", applied.getPayload());
    }

    @Test
    void invalidRulesAreRejected() {
        RuleEngine engine = new RuleEngine();
        assertThrows(IllegalArgumentException.class, () -> engine.setFromJson("not json"));
        assertThrows(IllegalArgumentException.class, () -> engine.setFromJson("[1,2,3]"));
    }

    @Test
    void rulesRoundTrip() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"action\":{\"type\":\"append\",\"value\":\"!\"}}]");
        assertEquals(1, engine.size());
        assertTrue(engine.toJson().contains("\"r1\""));
        engine.clear();
        assertEquals(0, engine.size());
    }

    @Test
    void countIsNotUsedWhenAnActionChangesNothing() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"match\":{\"regex\":\"A1|A2\",\"count\":1},"
                        + "\"action\":{\"type\":\"regexReplace\",\"pattern\":\"A1\","
                        + "\"replacement\":\"B1\"}}]");
        // The rule matches A2, but the action leaves the payload unchanged.
        assertFalse(engine.apply("A2", 1, "c2s", 1).isChanged());
        assertTrue(engine.apply("A1", 1, "c2s", 1).isChanged());
    }

    @Test
    void jsonFieldMatchSupportsNestedPath() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"match\":{\"jsonField\":\"frame.type\","
                        + "\"jsonValue\":\"set\"},\"action\":{\"type\":\"append\","
                        + "\"value\":\"!\"}}]");
        assertTrue(
                engine.apply("{\"frame\":{\"type\":\"set\"}}", 1, "c2s", 1).isChanged());
        assertFalse(
                engine.apply("{\"frame\":{\"type\":\"get\"}}", 1, "c2s", 1).isChanged());
    }

    @Test
    void rawJsonSetsATypedValue() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"action\":{\"type\":\"setJson\","
                        + "\"path\":\"enabled\",\"value\":\"true\",\"rawJson\":true}}]");
        String result = engine.apply("{\"enabled\":false}", 1, "c2s", 1).getPayload();
        assertTrue(result.contains("\"enabled\":true"), result);
    }

    @Test
    void removeJsonDeletesNestedField() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"action\":{\"type\":\"removeJson\","
                        + "\"path\":\"a.b\"}}]");
        String result = engine.apply("{\"a\":{\"b\":1,\"c\":2}}", 1, "c2s", 1).getPayload();
        assertFalse(result.contains("\"b\""), result);
        assertTrue(result.contains("\"c\":2"), result);
    }

    @Test
    void setJsonKeepsOtherFieldsExactlyAsWritten() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"action\":{\"type\":\"setJson\","
                        + "\"path\":\"a\",\"value\":\"2\"}}]");
        String input =
                "{\"a\":\"1\",\"n\":\"null\",\"s\":\"[1]\","
                        + "\"f\":1.0,\"big\":12345678901234567890}";
        assertEquals(
                "{\"a\":\"2\",\"n\":\"null\",\"s\":\"[1]\","
                        + "\"f\":1.0,\"big\":12345678901234567890}",
                engine.apply(input, 1, "c2s", 1).getPayload());
    }

    @Test
    void setJsonStringValueThatLooksLikeJsonStaysString() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"action\":{\"type\":\"setJson\","
                        + "\"path\":\"a\",\"value\":\"[1]\"}}]");
        assertEquals(
                "{\"a\":\"[1]\"}",
                engine.apply("{\"a\":\"1\"}", 1, "c2s", 1).getPayload());
    }

    @Test
    void removeJsonRemovesAnArrayItem() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"action\":{\"type\":\"removeJson\","
                        + "\"path\":\"items[0]\"}}]");
        assertEquals(
                "{\"items\":[2]}",
                engine.apply("{\"items\":[1,2]}", 1, "c2s", 1).getPayload());
    }

    @Test
    void jsonFieldWithoutValueMatchesWhenFieldExists() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"match\":{\"jsonField\":\"a\"},"
                        + "\"action\":{\"type\":\"append\",\"value\":\"!\"}}]");
        assertEquals(
                "{\"a\":\"1\"}!",
                engine.apply("{\"a\":\"1\"}", 1, "c2s", 1).getPayload());
        assertFalse(engine.apply("{\"b\":\"1\"}", 1, "c2s", 1).isChanged());
    }

    @Test
    void jsonFieldSupportsDottedArrayIndex() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"match\":{\"jsonField\":\"items.0\","
                        + "\"jsonValue\":\"1\"},\"action\":{\"type\":\"append\","
                        + "\"value\":\"!\"}}]");
        assertEquals(
                "{\"items\":[1,2]}!",
                engine.apply("{\"items\":[1,2]}", 1, "c2s", 1).getPayload());
    }

    @Test
    void badReplacementGroupIsRejectedAtLoad() {
        RuleEngine engine = new RuleEngine();
        IllegalArgumentException error =
                assertThrows(
                        IllegalArgumentException.class,
                        () ->
                                engine.setFromJson(
                                        "[{\"id\":\"r1\",\"action\":{"
                                                + "\"type\":\"regexReplace\","
                                                + "\"pattern\":\"b\","
                                                + "\"replacement\":\"$9\"}}]"));
        assertTrue(error.getMessage().contains("missing group"), error.getMessage());
    }

    @Test
    void ruleWithoutOpcodeSkipsControlFrames() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"action\":{\"type\":\"append\",\"value\":\"!\"}}]");
        assertFalse(engine.apply("ping", 1, "c2s", 9).isChanged());
        assertTrue(engine.apply("data", 1, "c2s", 1).isChanged());
    }

    @Test
    void setJsonAndJsonFieldMatchWorkInsideFramedProtocolPayload() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r1\",\"match\":{\"direction\":\"c2s\","
                        + "\"jsonField\":\"type\",\"jsonValue\":\"message\"},"
                        + "\"action\":{\"type\":\"setJson\",\"path\":\"secret\","
                        + "\"value\":\"CW-REDACTED\"}}]");
        RuleEngine.Applied applied =
                engine.apply(
                        "42[\"message\",{\"type\":\"message\",\"secret\":\"old\"}]",
                        1,
                        "c2s",
                        1);
        assertTrue(applied.isChanged());
        assertTrue(
                applied.getPayload()
                        .contains("42[\"message\",{\"type\":\"message\",\"secret\":\"CW-REDACTED\"}]"),
                applied.getPayload());
    }
}
