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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.active.ActiveWsClient;
import com.crimsonwall.crimsonwebsocket.active.AuthorizationReplayResult;
import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import com.crimsonwall.crimsonwebsocket.active.RoleCredential;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class RoleMatrixTest {

    @Test
    void parsesRoleCredentialsAndRedactsToString() {
        List<RoleCredential> roles =
                RoleCredential.fromJsonArray(
                        "[{\"name\":\"userB\",\"header\":\"Cookie\",\"value\":\"session=CW-B\"},"
                                + "{\"header\":\"Authorization\",\"value\":\"Bearer CW-ADMIN\"}]");
        assertEquals(2, roles.size());
        assertEquals("userB", roles.get(0).getName());
        assertEquals("role-2", roles.get(1).getName());
        assertFalse(roles.get(0).toString().contains("CW-B"));
        assertFalse(roles.get(1).toString().contains("CW-ADMIN"));
        assertThrows(
                IllegalArgumentException.class,
                () -> RoleCredential.fromJsonArray("[{\"header\":\"Cookie\"}]"));
        assertThrows(
                IllegalArgumentException.class, () -> RoleCredential.fromJsonArray("{}"));
    }

    @Test
    void roleMatrixReportsEachBypassAndCoverage() throws Exception {
        try (WeakEchoServer server = new WeakEchoServer()) {
            HandshakeContext baseline =
                    new HandshakeContext(
                            URI.create("ws://localhost:" + server.port() + "/ws"),
                            Map.of("Cookie", "session=CW-ORIGINAL"),
                            "https://crimsonwall.com");
            FrameRecord frame =
                    new FrameRecord(
                            1,
                            5,
                            "c2s",
                            1,
                            0L,
                            21,
                            "{\"id\":1,\"q\":\"data\"}",
                            "{\"id\":1,\"q\":\"data\"}",
                            false,
                            null);
            Profile profile =
                    new Profile(
                            "role-test",
                            Map.of(),
                            List.of(),
                            new Profile.OracleSettings(List.of(), 1000));
            ScenarioOptions options =
                    ScenarioOptions.builder()
                            .runCswsh(false)
                            .runTransport(false)
                            .runAuthReplay(true)
                            .roleCredentialsJson(
                                    "[{\"name\":\"userB\",\"header\":\"Cookie\",\"value\":\"session=CW-B\"},"
                                            + "{\"name\":\"admin\",\"header\":\"Authorization\",\"value\":\"Bearer CW-ADMIN\"}]")
                            .changeIds(false)
                            .allowWriteReplay(true)
                            .frames(List.of(frame))
                            .replyTimeout(Duration.ofSeconds(2))
                            .build();
            List<Finding> collected = new ArrayList<>();
            ScenarioResult result =
                    new ScenarioRunner(
                                    new ActiveWsClient(Duration.ofSeconds(2)), collected::add)
                            .run(baseline, 5, profile, options);
            assertEquals(
                    2,
                    result.getAuthReplayResults().stream()
                            .filter(r -> r.getStatus() == AuthorizationReplayResult.Status.BYPASSED)
                            .count());
            assertEquals(2, result.getFindings().size());
            assertTrue(result.getCoverage().getChecksRun().contains("authz-role-matrix"));
            assertTrue(
                    result.getFindings().stream()
                            .anyMatch(f -> f.getTitle().contains("userB")
                                    && f.getEvidence().contains("role 'userB'")));
            assertTrue(
                    result.getFindings().stream()
                            .allMatch(
                                    f ->
                                            !String.valueOf(f.getEvidence()).contains("CW-B")
                                                    && !String.valueOf(f.getEvidence())
                                                            .contains("CW-ADMIN")));
            assertFalse(collected.isEmpty());
        }
    }
}
