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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.active.ActiveWsClient;
import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzEngine;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzResult;
import com.crimsonwall.crimsonwebsocket.fuzz.MutationFuzzEngine;
import com.crimsonwall.crimsonwebsocket.mutation.MutationMode;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class MutationFuzzTest {

    private static final String TEMPLATE = "{\"id\":1,\"q\":\"base\"}";

    @Test
    void mutationEngineRunsAllModesAgainstEchoServer() throws Exception {
        try (WeakEchoServer server = new WeakEchoServer()) {
            HandshakeContext baseline =
                    new HandshakeContext(
                            URI.create("ws://localhost:" + server.port() + "/ws"),
                            Map.of(),
                            "https://crimsonwall.com");
            ActiveWsClient client = new ActiveWsClient(Duration.ofSeconds(2));
            Profile profile =
                    new Profile(
                            "mutation-test",
                            Map.of(),
                            List.of(),
                            new Profile.OracleSettings(List.of(), 0L));
            MutationFuzzEngine engine =
                    new MutationFuzzEngine(
                            profile,
                            Duration.ofSeconds(2),
                            SetupMacro.empty(),
                            null);
            FuzzEngine.SessionFactory factory = () -> client.connect(baseline);
            List<FuzzResult> results =
                    engine.runWithFactory(
                            factory,
                            TEMPLATE,
                            "q",
                            List.of(MutationMode.values()));
            assertEquals(5, results.size());
            assertTrue(results.stream().allMatch(FuzzResult::isInteresting));
            assertTrue(results.stream().anyMatch(r -> r.getPayload().contains("12345")));
            assertTrue(results.stream().anyMatch(r -> !r.getPayload().contains("\"q\"")));
            assertEquals(0, engine.getLastSkipped());
        }
    }

    @Test
    void scenarioRunnerExecutesMutationFuzzingAndReportsCoverage() throws Exception {
        try (WeakEchoServer server = new WeakEchoServer()) {
            HandshakeContext baseline =
                    new HandshakeContext(
                            URI.create("ws://localhost:" + server.port() + "/ws"),
                            Map.of(),
                            "https://crimsonwall.com");
            Profile profile =
                    new Profile(
                            "mutation-scenario",
                            Map.of(),
                            List.of(),
                            new Profile.OracleSettings(List.of(), 0L));
            ScenarioOptions options =
                    ScenarioOptions.builder()
                            .runCswsh(false)
                            .runTransport(false)
                            .runAuthReplay(false)
                            .fuzzTemplate(TEMPLATE)
                            .mutationFuzzing(true)
                            .replyTimeout(Duration.ofSeconds(2))
                            .build();
            List<com.crimsonwall.crimsonwebsocket.model.Finding> collected = new ArrayList<>();
            ScenarioResult result =
                    new ScenarioRunner(
                                    new ActiveWsClient(Duration.ofSeconds(2)),
                                    collected::add)
                            .run(baseline, 9, profile, options);
            assertEquals(5, result.getFuzzResults().size());
            assertTrue(result.getCoverage().getChecksRun().contains("mutation-fuzz"));
            assertFalse(result.getFindings().isEmpty());
            assertFalse(collected.isEmpty());
        }
    }
}
