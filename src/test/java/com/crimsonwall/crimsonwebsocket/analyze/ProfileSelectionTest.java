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
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import com.crimsonwall.crimsonwebsocket.profile.ProfileLoader;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ProfileSelectionTest {

    private static FrameRecord frame(long id, String payload) {
        return new FrameRecord(
                id, 1, "c2s", 1, 0L, payload.length(), payload, payload, false, null);
    }

    @Test
    void bundledProfileSelectsItsChecks() throws IOException {
        Profile profile = ProfileLoader.fromResource("owasp-default");
        CollectingSink sink = new CollectingSink();

        List<CheckResult> results =
                CheckEngine.withDefaults()
                        .run(
                                profile,
                                List.of(frame(1, "{\"password\":\"CW-pass\"}")),
                                Map.of(1, "ws://app.crimsonwall.com/s"),
                                sink);

        assertEquals(profile.getChecks().size(), results.size());
        assertEquals(1, sink.countFor("cleartext-transport"));
        assertEquals(1, sink.countFor("sensitive-value-in-frame"));
    }

    @Test
    void unknownKindIsSkipped() {
        Profile profile =
                ProfileLoader.fromJson(
                        "{\"name\":\"crimson-x\",\"checks\":[{\"id\":\"a\",\"kind\":\"nothing\"}]}");

        List<CheckResult> results =
                CheckEngine.withDefaults().run(profile, List.of(), Map.of(), new CollectingSink());

        assertEquals(CheckResult.SKIP, results.get(0).getStatus());
    }

    @Test
    void badPatternGivesErrorStatus() {
        Profile profile =
                ProfileLoader.fromJson(
                        "{\"name\":\"crimson-x\",\"checks\":[{\"id\":\"a\",\"kind\":\"regexFrame\","
                                + "\"params\":{\"pattern\":\"(\"}}]}");

        List<CheckResult> results =
                CheckEngine.withDefaults().run(profile, List.of(), Map.of(), new CollectingSink());

        assertEquals(CheckResult.ERROR, results.get(0).getStatus());
    }

    @Test
    void missingParameterGivesErrorStatus() {
        Profile profile =
                ProfileLoader.fromJson(
                        "{\"name\":\"crimson-x\",\"checks\":[{\"id\":\"a\",\"kind\":\"regexFrame\"}]}");

        List<CheckResult> results =
                CheckEngine.withDefaults().run(profile, List.of(), Map.of(), new CollectingSink());

        assertEquals(CheckResult.ERROR, results.get(0).getStatus());
    }

    @Test
    void passAndFailStatus() {
        Profile profile =
                ProfileLoader.fromJson(
                        "{\"name\":\"crimson-x\",\"checks\":[{\"id\":\"a\",\"kind\":\"regexFrame\","
                                + "\"params\":{\"pattern\":\"CW-hit\"}}]}");
        CheckEngine engine = CheckEngine.withDefaults();

        assertEquals(
                CheckResult.PASS,
                engine.run(profile, List.of(frame(1, "none")), Map.of(), new CollectingSink())
                        .get(0)
                        .getStatus());
        assertEquals(
                CheckResult.FAIL,
                engine.run(profile, List.of(frame(1, "CW-hit")), Map.of(), new CollectingSink())
                        .get(0)
                        .getStatus());
    }

    @Test
    void badProfileIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> ProfileLoader.fromJson("{\"name\":\"\"}"));
    }
}
