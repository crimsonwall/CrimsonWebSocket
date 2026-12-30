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
package com.crimsonwall.crimsonwebsocket.profile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import org.junit.jupiter.api.Test;

/** Tests the profile loader and the bundled default profile. */
class ProfileLoaderTest {

    @Test
    void bundledDefaultProfileLoads() throws IOException {
        Profile profile = ProfileLoader.fromResource("owasp-default");
        assertEquals("owasp-default", profile.getName());
        assertFalse(profile.getPayloadSet("sqli").isEmpty());
        assertFalse(profile.getChecks().isEmpty());
        assertTrue(profile.getOracle().getTimingThresholdMs() > 0);
    }

    @Test
    void jsonWithoutNameIsRejected() {
        assertThrows(
                IllegalArgumentException.class, () -> ProfileLoader.fromJson("{\"checks\":[]}"));
    }

    @Test
    void checkWithoutKindIsRejected() {
        String json = "{\"name\":\"crimson-test\",\"checks\":[{\"id\":\"c1\"}]}";
        assertThrows(IllegalArgumentException.class, () -> ProfileLoader.fromJson(json));
    }

    @Test
    void payloadSetsAndParamsParse() {
        String json =
                "{\"name\":\"crimson-test\","
                        + "\"payloadSets\":{\"sqli\":[\"CW-A\",\"CW-B\"]},"
                        + "\"checks\":[{\"id\":\"c1\",\"kind\":\"transport\","
                        + "\"params\":{\"requireTls\":\"true\"}}],"
                        + "\"oracle\":{\"errorStrings\":[\"SQLException\"],\"timingThresholdMs\":500}}";
        Profile profile = ProfileLoader.fromJson(json);
        assertEquals(2, profile.getPayloadSet("sqli").size());
        assertEquals("true", profile.getChecks().get(0).getParams().get("requireTls"));
        assertEquals(500, profile.getOracle().getTimingThresholdMs());
        assertEquals(1, profile.getOracle().getErrorStrings().size());
    }

    @Test
    void badBundledNameIsRejected() {
        assertThrows(
                IllegalArgumentException.class, () -> ProfileLoader.fromResource("../owasp-default"));
        assertThrows(IllegalArgumentException.class, () -> ProfileLoader.fromResource("a/b"));
    }

    @Test
    void nestedWrongTypeGivesAClearError() {
        String json = "{\"name\":\"crimson-x\",\"checks\":[{\"id\":\"c1\",\"kind\":\"transport\",\"params\":5}]}";
        assertThrows(IllegalArgumentException.class, () -> ProfileLoader.fromJson(json));
    }

    @Test
    void payloadStringsThatLookLikeJsonArePreserved() {
        String json =
                "{\"name\":\"crimson-test\",\"payloadSets\":{\"s\":"
                        + "[\"true\",\"null\",\"[]\",\"{}\",\"-1\",\"[1]\"]}}";
        Profile profile = ProfileLoader.fromJson(json);
        assertEquals(
                java.util.List.of("true", "null", "[]", "{}", "-1", "[1]"),
                profile.getPayloadSet("s"));
    }
}
