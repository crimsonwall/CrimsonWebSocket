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

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import com.crimsonwall.crimsonwebsocket.profile.ProfileLoader;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Runs the sample ERP profile. The profile lives in the test resources. It replaces the old
 * ERP self test, which was part of the core.
 */
class ErpProfileTest {

    private static Profile profile;

    @BeforeAll
    static void load() throws IOException {
        profile = ProfileLoader.fromFile(Path.of("src/test/resources/profiles/sample-erp.json"));
    }

    private static FrameRecord frame(long id, int channel, String direction, String payload) {
        return new FrameRecord(
                id, channel, direction, 1, 0L, payload.length(), payload, payload, false, null);
    }

    private static long findings(String checkId, List<FrameRecord> frames) {
        CollectingSink sink = new CollectingSink();
        List<CheckResult> results = CheckEngine.withDefaults().run(profile, frames, Map.of(), sink);
        for (CheckResult result : results) {
            assertEquals(CheckResult.PASS.equals(result.getStatus()) || result.getCount() > 0, true);
            assertEquals(false, CheckResult.ERROR.equals(result.getStatus()), result.getDetail());
        }
        return sink.countFor(checkId);
    }

    @Test
    void profileHasSixChecks() {
        assertEquals(6, profile.getChecks().size());
    }

    @Test
    void writerTokenTextFails() {
        List<FrameRecord> frames = new ArrayList<>();
        frames.add(frame(1, 1, "c2s", "{\"type\":\"open\",\"program\":\"genplm\"}"));
        frames.add(frame(2, 1, "s2c", "{\"writerToken\":\"CW-TOKEN\"}"));

        assertEquals(1, findings("writer-token-exposed", frames));
    }

    @Test
    void sharedQueueFails() {
        List<FrameRecord> frames = new ArrayList<>();
        frames.add(frame(1, 1, "s2c", "{\"type\":\"opened\",\"queues\":{\"p2u\":\"P2U_A\",\"u2p\":\"U2P_A\"}}"));
        frames.add(frame(2, 2, "s2c", "{\"type\":\"opened\",\"queues\":{\"p2u\":\"P2U_A\",\"u2p\":\"U2P_B\"}}"));

        assertEquals(1, findings("queue-shared", frames));
    }

    @Test
    void distinctQueuePasses() {
        List<FrameRecord> frames = new ArrayList<>();
        frames.add(frame(1, 1, "s2c", "{\"type\":\"opened\",\"queues\":{\"p2u\":\"P2U_A\"}}"));
        frames.add(frame(2, 2, "s2c", "{\"type\":\"opened\",\"queues\":{\"p2u\":\"P2U_B\"}}"));

        assertEquals(0, findings("queue-shared", frames));
    }

    @Test
    void suppliedQueueReuseFails() {
        List<FrameRecord> frames = new ArrayList<>();
        frames.add(
                frame(1, 1, "c2s",
                        "{\"type\":\"open\",\"program\":\"genplm\",\"queues\":"
                                + "{\"p2u\":\"P2U_A\",\"u2p\":\"U2P_A\"}}"));
        frames.add(frame(2, 1, "s2c", "{\"type\":\"opened\",\"queues\":{\"p2u\":\"P2U_A\",\"u2p\":\"U2P_B\"}}"));

        assertEquals(1, findings("queue-supplied", frames));
    }

    @Test
    void suppliedQueueReplacedPasses() {
        List<FrameRecord> frames = new ArrayList<>();
        frames.add(
                frame(1, 1, "c2s",
                        "{\"type\":\"open\",\"program\":\"genplm\",\"queues\":"
                                + "{\"p2u\":\"P2U_A\",\"u2p\":\"U2P_A\"}}"));
        frames.add(frame(2, 1, "s2c", "{\"type\":\"opened\",\"queues\":{\"p2u\":\"P2U_B\",\"u2p\":\"U2P_B\"}}"));

        assertEquals(0, findings("queue-supplied", frames));
    }

    @Test
    void sharedViewModelFails() {
        String body = "{\"type\":\"erp\",\"frame\":{\"type\":\"vmSetMsg\",\"viewModelId\":\"VM-A\"}}";
        List<FrameRecord> frames = List.of(frame(1, 1, "s2c", body), frame(2, 2, "s2c", body));

        assertEquals(1, findings("view-model-shared", frames));
    }

    @Test
    void openBindingMismatchFails() {
        List<FrameRecord> frames = new ArrayList<>();
        frames.add(
                frame(1, 1, "c2s",
                        "{\"type\":\"open\",\"program\":\"genplm\",\"company\":\"EDU1\","
                                + "\"operator\":\"PEN2\"}"));
        frames.add(
                frame(2, 1, "s2c",
                        "{\"type\":\"opened\",\"program\":\"genplm\",\"company\":\"EDU1\","
                                + "\"operator\":\"PEN4\"}"));

        assertEquals(1, findings("open-binding", frames));
    }

    @Test
    void openBindingMatchPasses() {
        List<FrameRecord> frames = new ArrayList<>();
        frames.add(
                frame(1, 1, "c2s",
                        "{\"type\":\"open\",\"program\":\"GENPLM\",\"company\":\"edu1\","
                                + "\"operator\":\"pen2\"}"));
        frames.add(
                frame(2, 1, "s2c",
                        "{\"type\":\"opened\",\"program\":\"genplm\",\"company\":\"EDU1\","
                                + "\"operator\":\"PEN2\"}"));

        assertEquals(0, findings("open-binding", frames));
    }

    @Test
    void badProgramRefusedPasses() {
        List<FrameRecord> frames = new ArrayList<>();
        frames.add(frame(1, 1, "c2s", "{\"type\":\"open\",\"program\":\"..\\\\genplm\"}"));
        frames.add(frame(2, 1, "s2c", "{\"type\":\"error\",\"message\":\"not six characters\"}"));

        assertEquals(0, findings("program-shape", frames));
    }

    @Test
    void badProgramAcceptedFails() {
        List<FrameRecord> frames = new ArrayList<>();
        frames.add(frame(1, 1, "c2s", "{\"type\":\"open\",\"program\":\"abc\"}"));
        frames.add(frame(2, 1, "s2c", "{\"type\":\"opened\"}"));

        assertEquals(1, findings("program-shape", frames));
    }
}
