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

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.active.ActiveSession;
import com.crimsonwall.crimsonwebsocket.active.ActiveWsClient;
import com.crimsonwall.crimsonwebsocket.active.ConnectionOutcome;
import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import com.crimsonwall.crimsonwebsocket.active.Reply;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzTarget;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** End-to-end workflow against a deliberately weak local WebSocket echo server. */
class LiveWorkflowTest {

    @Test
    void weakServerProducesCswshFuzzAndReplayFindings() throws Exception {
        try (WeakEchoServer server = new WeakEchoServer()) {
            HandshakeContext baseline =
                    new HandshakeContext(
                            URI.create("ws://localhost:" + server.port() + "/ws"),
                            Map.of("Cookie", "session=CW-ORIGINAL"),
                            "https://crimsonwall.com");
            FrameRecord frame =
                    new FrameRecord(
                            1,
                            3,
                            "c2s",
                            1,
                            0L,
                            8,
                            "{\"id\":1}",
                            "{\"id\":1}",
                            false,
                            null);
            Profile profile =
                    new Profile(
                            "crimson-test",
                            Map.of("probe", List.of("CW-PROBE")),
                            List.of(),
                            new Profile.OracleSettings(List.of("SQLException"), 1000));
            ScenarioOptions options =
                    ScenarioOptions.builder()
                            .runCswsh(true)
                            .runTransport(false)
                            .runAuthReplay(true)
                            .changeIds(false)
                            .allowWriteReplay(true)
                            .credentialHeader("Cookie")
                            .foreignCredentialValue("session=CW-FOREIGN")
                            .frames(List.of(frame))
                            .fuzzTemplate("{\"q\":\"CW-BASE\"}")
                            .fuzzTarget(FuzzTarget.jsonPath("q"))
                            .addPayloadSet("probe")
                            .replyTimeout(Duration.ofSeconds(2))
                            .build();
            List<Finding> collected = new ArrayList<>();
            ScenarioResult result =
                    new ScenarioRunner(
                                    new ActiveWsClient(Duration.ofSeconds(2)),
                                    collected::add)
                            .run(baseline, 3, profile, options);
            assertTrue(
                    result.getFindings().stream()
                            .anyMatch(f -> f.getCheckId().equals("cswsh-forged-origin")));
            assertTrue(
                    result.getFindings().stream()
                            .anyMatch(f -> f.getCheckId().equals("fuzz-reflected")));
            assertTrue(
                    result.getAuthReplayResults().stream()
                            .anyMatch(
                                    r ->
                                            r.getStatus()
                                                    == com.crimsonwall.crimsonwebsocket.active
                                                            .AuthorizationReplayResult.Status
                                                            .BYPASSED));
            assertFalse(collected.isEmpty());
            assertFalse(server.handshakes().isEmpty());
            assertTrue(
                    result.getFindings().stream()
                            .allMatch(f -> !String.valueOf(f.getEvidence()).contains("CW-ORIGINAL")));
            assertEquals(java.util.Set.of(3), result.getCoverage().getChannelIds());
            assertEquals(1, result.getCoverage().getFuzzPayloads());
            assertEquals(1, result.getCoverage().getFuzzInteresting());
            assertTrue(result.getCoverage().getChecksRun().contains("cswsh-matrix"));
            assertTrue(result.getCoverage().getChecksRun().contains("authz-replay"));
            assertTrue(result.getCoverage().getChecksRun().contains("fuzz"));
            assertTrue(result.getCoverage().getPayloadSets().contains("probe"));
        }
    }

    @Test
    void correlatedReplySkipsNotificationsAndOtherIds() throws Exception {
        try (WeakEchoServer server =
                new WeakEchoServer(
                        frame -> {
                            if (frame.contains("\"id\":\"2\"")) {
                                return List.of(
                                        "{\"jsonrpc\":\"2.0\",\"method\":\"notify\",\"params\":{}}",
                                        "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":\"stale\"}",
                                        "{\"jsonrpc\":\"2.0\",\"id\":\"2\",\"result\":\"wanted\"}");
                            }
                            return List.of("{\"jsonrpc\":\"2.0\",\"id\":\"3\",\"result\":\"next\"}");
                        })) {
            HandshakeContext baseline =
                    new HandshakeContext(
                            URI.create("ws://localhost:" + server.port() + "/ws"),
                            Map.of(),
                            "https://crimsonwall.com");
            try (ConnectionOutcome outcome =
                    new ActiveWsClient(Duration.ofSeconds(2)).attempt(baseline)) {
                assertTrue(outcome.isAccepted(), outcome.describe());
                ActiveSession session = outcome.getSession();
                Reply reply =
                        session.sendTextAndWait(
                                "{\"jsonrpc\":\"2.0\",\"id\":\"2\",\"method\":\"get\"}",
                                Duration.ofSeconds(2));
                assertFalse(reply.isTimedOut());
                assertTrue(reply.getText().contains("wanted"), reply.getText());
                List<String> unsolicited = session.drainUnsolicitedTexts();
                assertEquals(2, unsolicited.size());
                assertTrue(unsolicited.stream().anyMatch(text -> text.contains("notify")));
                assertTrue(unsolicited.stream().anyMatch(text -> text.contains("stale")));
            }
        }
    }

    @Test
    void plainReplyWithoutCorrelationIdStillWorks() throws Exception {
        try (WeakEchoServer server = new WeakEchoServer(frame -> List.of("plain ok"))) {
            HandshakeContext baseline =
                    new HandshakeContext(
                            URI.create("ws://localhost:" + server.port() + "/ws"),
                            Map.of(),
                            null);
            try (ConnectionOutcome outcome =
                    new ActiveWsClient(Duration.ofSeconds(2)).attempt(baseline)) {
                assertTrue(outcome.isAccepted(), outcome.describe());
                Reply reply =
                        outcome.getSession()
                                .sendTextAndWait("{\"id\":5,\"q\":\"x\"}", Duration.ofSeconds(2));
                assertEquals("plain ok", reply.getText());
            }
        }
    }

    @Test
    void automaticScanDerivesTargetsWithoutTemplateOrPath() throws Exception {
        try (WeakEchoServer server = new WeakEchoServer()) {
            HandshakeContext baseline =
                    new HandshakeContext(
                            URI.create("ws://localhost:" + server.port() + "/ws"),
                            Map.of(),
                            "https://crimsonwall.com");
            List<FrameRecord> frames =
                    List.of(
                            new FrameRecord(
                                    1,
                                    2,
                                    "c2s",
                                    1,
                                    0L,
                                    13,
                                    "{\"op\":\"get\"}",
                                    "{\"op\":\"get\"}",
                                    false,
                                    null));
            Profile profile =
                    new Profile(
                            "crimson-auto",
                            Map.of("probe", List.of("CW-AUTO")),
                            List.of(),
                            new Profile.OracleSettings(List.of(), 1000));
            ScenarioOptions options =
                    ScenarioOptions.builder()
                            .runCswsh(false)
                            .runTransport(false)
                            .runAuthReplay(false)
                            .frames(frames)
                            .replyTimeout(Duration.ofSeconds(2))
                            .build();
            List<Finding> collected = new ArrayList<>();
            ScenarioResult result =
                    AutoScanner.scan(
                            new ActiveWsClient(Duration.ofSeconds(2)),
                            baseline,
                            2,
                            profile,
                            frames,
                            options,
                            collected::add);
            assertFalse(result.getFuzzResults().isEmpty());
            assertTrue(
                    result.getFindings().stream()
                            .anyMatch(f -> f.getCheckId().startsWith("fuzz-")));
            assertFalse(collected.isEmpty());
        }
    }
}
