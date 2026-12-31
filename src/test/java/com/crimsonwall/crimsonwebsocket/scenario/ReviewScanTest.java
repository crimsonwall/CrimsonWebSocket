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
package com.crimsonwall.crimsonwebsocket.scenario;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.active.ActiveWsClient;
import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzResult;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Regression tests for the second review of the scan paths. */
class ReviewScanTest {

    private static final Profile PROFILE =
            new Profile(
                    "crimson-review",
                    Map.of("probe", List.of("CW-1", "CW-2")),
                    List.of(),
                    new Profile.OracleSettings(List.of(), 0L));

    private static FrameRecord frame(long id, String payload) {
        return new FrameRecord(id, 2, "c2s", 1, 0L, payload.length(), payload, payload, false, null);
    }

    @Test
    void scanDoesNotFuzzFramesThatAreNotKnownReads() {
        List<FrameRecord> frames =
                List.of(
                        frame(1, "{\"method\":\"checkout\",\"a\":\"x\"}"),
                        frame(2, "42[\"signOut\",{\"a\":1}]"));
        HandshakeContext baseline =
                new HandshakeContext(URI.create("ws://localhost:1/ws"), Map.of(), null);
        ScenarioOptions options =
                ScenarioOptions.builder()
                        .runCswsh(false)
                        .runTransport(false)
                        .runAuthReplay(false)
                        .frames(frames)
                        .build();
        ScenarioResult result =
                AutoScanner.scan(
                        new ActiveWsClient(Duration.ofSeconds(1)),
                        baseline,
                        2,
                        PROFILE,
                        frames,
                        options,
                        finding -> {});
        assertTrue(result.getFuzzResults().isEmpty());
        assertTrue(
                result.getWarnings().stream().anyMatch(w -> w.startsWith("2 client frame(s)")),
                result.getWarnings().toString());
    }

    @Test
    void stoppedRunStillGivesItsResults() throws Exception {
        try (WeakEchoServer server = new WeakEchoServer()) {
            HandshakeContext baseline =
                    new HandshakeContext(
                            URI.create("ws://localhost:" + server.port() + "/ws"),
                            Map.of(),
                            "https://crimsonwall.com");
            ScanControl control = new ScanControl();
            ScenarioOptions options =
                    ScenarioOptions.builder()
                            .runCswsh(false)
                            .runTransport(false)
                            .runAuthReplay(false)
                            .fuzzTemplate("{\"q\":\"base\"}")
                            .fuzzTarget(com.crimsonwall.crimsonwebsocket.fuzz.FuzzTarget.jsonPath("q"))
                            .addPayloadSet("probe")
                            .scanControl(control)
                            .replyTimeout(Duration.ofSeconds(2))
                            .build();
            List<FuzzResult> partial = new ArrayList<>();
            try {
                new ScenarioRunner(new ActiveWsClient(Duration.ofSeconds(2)), finding -> {})
                        .onFuzzResult(
                                result -> {
                                    partial.add(result);
                                    control.cancel();
                                })
                        .run(baseline, 9, PROFILE, options);
            } catch (ScanControl.CancelledException expected) {
                // The stop is the purpose of this test.
            }
            assertEquals(1, partial.size());
        }
    }
}
