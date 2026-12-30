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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

import net.sf.json.JSONObject;
import org.junit.jupiter.api.Test;

/** Tests payload injection by JSON path and by regex. */
class FuzzTargetTest {

    @Test
    void jsonPathSetsAFieldOneLevelDeep() {
        String template = "{\"name\":\"crimson-user\",\"value\":\"CW-OLD\"}";
        FuzzTarget target = FuzzTarget.jsonPath("value");
        String changed = target.apply(template, "' OR '1'='1");
        JSONObject object = JSONObject.fromObject(changed);
        assertEquals("' OR '1'='1", object.getString("value"));
        assertEquals("crimson-user", object.getString("name"));
    }

    @Test
    void jsonPathSetsAFieldInsideAnArray() {
        String template = "{\"items\":[{\"id\":\"CW-1\"},{\"id\":\"CW-2\"}]}";
        FuzzTarget target = FuzzTarget.jsonPath("items[1].id");
        String changed = target.apply(template, "<script>1</script>");
        JSONObject object = JSONObject.fromObject(changed);
        assertEquals("CW-1", object.getJSONArray("items").getJSONObject(0).getString("id"));
        assertEquals(
                "<script>1</script>", object.getJSONArray("items").getJSONObject(1).getString("id"));
    }

    @Test
    void jsonPathRejectsAFieldThatDoesNotExist() {
        String template = "{\"name\":\"crimson-user\"}";
        FuzzTarget target = FuzzTarget.jsonPath("missing");
        assertThrows(IllegalArgumentException.class, () -> target.apply(template, "CW-PAYLOAD"));
    }

    @Test
    void regexReplacesTheFirstMatch() {
        String template = "SEARCH crimson-query CW-OLD END";
        FuzzTarget target = FuzzTarget.regex("CW-OLD");
        String changed = target.apply(template, "' UNION SELECT NULL--");
        assertEquals("SEARCH crimson-query ' UNION SELECT NULL-- END", changed);
    }

    @Test
    void regexRejectsAPatternThatDoesNotMatch() {
        String template = "SEARCH crimson-query CW-OLD END";
        FuzzTarget target = FuzzTarget.regex("NOPE_NOT_THERE");
        assertThrows(IllegalArgumentException.class, () -> target.apply(template, "CW-PAYLOAD"));
    }

    @Test
    void jsonPathWritesTypedJsonLiterals() {
        FuzzTarget target = FuzzTarget.jsonPath("value");
        JSONObject bool = JSONObject.fromObject(target.apply("{\"value\":\"CW-old\"}", "true"));
        assertEquals(true, bool.get("value"));
        JSONObject number = JSONObject.fromObject(target.apply("{\"value\":\"CW-old\"}", "-1"));
        assertEquals(-1, number.getInt("value"));
        JSONObject array = JSONObject.fromObject(target.apply("{\"value\":\"CW-old\"}", "[]"));
        assertTrue(array.get("value") instanceof net.sf.json.JSONArray);
    }

    @Test
    void badRegexIsRejectedWhenTheTargetIsBuilt() {
        assertThrows(IllegalArgumentException.class, () -> FuzzTarget.regex("("));
    }
}
