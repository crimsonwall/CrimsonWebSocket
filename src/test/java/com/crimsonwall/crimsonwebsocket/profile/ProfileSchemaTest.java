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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ProfileSchemaTest {

    @Test
    void acceptsSchemaVersionOne() {
        Profile profile =
                ProfileLoader.fromJson(
                        "{\"name\":\"p\",\"schemaVersion\":1,\"checks\":[]}");
        assertEquals("p", profile.getName());
    }

    @Test
    void rejectsUnknownParameterAndUnknownTopLevelField() {
        IllegalArgumentException error =
                assertThrows(
                        IllegalArgumentException.class,
                        () ->
                                ProfileLoader.fromJson(
                                        "{\"name\":\"p\",\"unknown\":1,\"checks\":["
                                                + "{\"id\":\"c\",\"kind\":\"transport\","
                                                + "\"params\":{\"bad\":\"x\"}}]}"));
        assertTrue(error.getMessage().contains("unknown top-level field"), error.getMessage());
        assertTrue(error.getMessage().contains("unknown parameter"), error.getMessage());
    }

    @Test
    void loadsIncludedProfile(@TempDir Path dir) throws Exception {
        Files.writeString(
                dir.resolve("base.json"),
                "{\"name\":\"base\",\"payloadSets\":{\"a\":[\"CW-1\"]}}");
        Path main = dir.resolve("main.json");
        Files.writeString(
                main,
                "{\"name\":\"main\",\"include\":\"base.json\","
                        + "\"payloadSets\":{\"b\":[\"CW-2\"]}}");
        Profile profile = ProfileLoader.fromFile(main);
        assertEquals(2, profile.getPayloadSets().size());
        assertEquals("CW-1", profile.getPayloadSet("a").get(0));
        assertEquals("CW-2", profile.getPayloadSet("b").get(0));
    }

    @Test
    void childProfileOverridesIncludedCheckWithSameId() throws Exception {
        Path dir = Files.createTempDirectory("crimson-profile");
        try {
            Files.writeString(
                    dir.resolve("base.json"),
                    "{\"name\":\"base\",\"checks\":[{\"id\":\"c1\",\"kind\":\"transport\","
                            + "\"params\":{\"requireTls\":\"true\"}}]}");
            Path main = dir.resolve("main.json");
            Files.writeString(
                    main,
                    "{\"name\":\"main\",\"include\":\"base.json\","
                            + "\"checks\":[{\"id\":\"c1\",\"kind\":\"transport\","
                            + "\"params\":{\"requireTls\":\"false\"}}]}");
            Profile profile = ProfileLoader.fromFile(main);
            assertEquals(1, profile.getChecks().size());
            assertEquals("false", profile.getChecks().get(0).getParams().get("requireTls"));
        } finally {
            Files.deleteIfExists(dir.resolve("base.json"));
            Files.deleteIfExists(dir.resolve("main.json"));
            Files.deleteIfExists(dir);
        }
    }
}
