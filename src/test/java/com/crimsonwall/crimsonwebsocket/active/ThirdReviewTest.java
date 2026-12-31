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
package com.crimsonwall.crimsonwebsocket.active;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

import java.net.URI;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.mockito.Answers;
import org.mockito.MockedStatic;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.network.ConnectionParam;

/** Regression tests for the third review of the replay, logout and TLS checks. */
class ThirdReviewTest {

    @Test
    void framesInDoubtAreNotReads() {
        String[] frames = {
            "{\"method\":\"call\",\"params\":{\"name\":\"wipeUsers\",\"arguments\":{\"type\":\"listAll\"}}}",
            "{\"type\":\"request\",\"name\":\"deactivateUser\",\"data\":{\"type\":\"getInfo\"}}",
            "{\"type\":\"get\",\"action\":{\"name\":\"wipeUsers\"}}",
            "{\"type\":\"get\",\"action\":[\"crimson\"]}",
            "{\"type\":\"get\",\"command\":{\"target-x\":\"crimson\"}}",
            "[\"1\",\"2\",\"room:crimson\",\"wipe_room\",{\"type\":\"get\"}]",
            "[2,\"CW-1\",\"Reboot\",{\"type\":\"get\"}]",
            "[\"get\",\"wipe_room\"]",
            "{\"method\":\"call\",\"params\":[\"wipeUsers\",{\"type\":\"get\"}]}",
            "{\"type\":\"subscribe\",\"payload\":{\"id\":\"CW-abc\",\"variables\":{}}}",
            "{\"type\":\"query\",\"sql\":\"delete from crimson\"}",
            "{\"method\":\"account.deactivate.status\"}",
            "{\"method\":\"subscribe\",\"params\":{\"name\":\"rebootServer\"}}",
            "{\"method\":\"unsubscribe\"}",
            "{\"method\":\"subscribeAndDelete\"}"
        };
        for (String frame : frames) {
            assertFalse(AuthReplayChecker.isReadFrame(frame), frame);
        }
    }

    @Test
    void normalReadsStayReads() {
        String[] frames = {
            "{\"method\":\"subscribeToAccount\",\"params\":{\"accountId\":1}}",
            "{\"method\":\"subscribeOrders\"}",
            "{\"type\":\"subscribe\",\"name\":\"orders\"}",
            "{\"method\":\"getUser\",\"params\":{\"name\":\"crimson a\"}}",
            "{\"type\":\"request\",\"name\":\"getUser\",\"data\":{\"type\":\"getInfo\"}}",
            "{\"method\":\"call\",\"params\":{\"name\":\"listUsers\"}}",
            "{\"command\":{\"name\":\"getUser\"}}",
            "{\"type\":1,\"target\":\"GetUser\",\"arguments\":[\"CW-1\"]}",
            "{\"method\":\"getUsers\",\"params\":[\"CW-1\"]}",
            "[\"getOrder\",\"CW-1\"]",
            "42[\"subscribe\",\"orders\"]",
            "[\"call\",\"getUser\",\"CW-1\"]"
        };
        for (String frame : frames) {
            assertTrue(AuthReplayChecker.isReadFrame(frame), frame);
        }
    }

    private static boolean same(String before, String after) {
        return SessionLifeChecker.sameAnswer(Reply.text(before, 1), Reply.text(after, 1));
    }

    @Test
    void denialAfterLogoutIsNotTheSameAnswer() {
        String before = "{\"type\":\"reply\",\"result\":\"CW-secret\"}";
        assertFalse(same(before, "{\"type\":\"reply\",\"result\":\"unauthorized\"}"));
        assertFalse(same(before, "{\"type\":\"reply\",\"result\":\"welcome crimson\"}"));
        assertFalse(
                same(
                        "{\"message\":\"CW-secret\"}",
                        "{\"message\":\"login required\"}"));
        assertFalse(same("{\"info\":\"CW-secret\"}", "{\"info\":\"login_required\"}"));
        assertFalse(same("{\"data\":\"CW-secret\"}", "{\"data\":\"welcome crimson\"}"));
    }

    @Test
    void constantErrorIsNotProofOfAnOpenSession() {
        for (String reply :
                new String[] {
                    "{\"type\":\"unknown\",\"code\":400}",
                    "{\"type\":\"error\"}",
                    "{\"status\":404}",
                    "{\"success\":false}",
                    "{\"message\":\"login required\"}",
                    "unknown command"
                }) {
            assertFalse(same(reply, reply), reply);
        }
    }

    @Test
    void sessionDataAfterLogoutIsStillTheSameAnswer() {
        assertTrue(
                same(
                        "{\"type\":\"reply\",\"result\":\"CW balance 10\"}",
                        "{\"type\":\"reply\",\"result\":\"CW balance 12\"}"));
        assertTrue(same("{\"code\":200,\"data\":[1]}", "{\"code\":200,\"data\":[2]}"));
        String list = "{\"data\":[{\"state\":\"denied\"}]}";
        assertTrue(same(list, list));
    }

    @Test
    void tlsCheckUsesTheZapProxyWithInsecureTls() {
        ConnectionParam settings = mock(ConnectionParam.class);
        when(settings.isUseSocksProxy()).thenReturn(true);
        OptionsParam options = mock(OptionsParam.class);
        when(options.getConnectionParam()).thenReturn(settings);
        Model model = mock(Model.class);
        when(model.getOptionsParam()).thenReturn(options);
        when(settings.isUseProxy(anyString())).thenReturn(false);
        try (MockedStatic<Model> models = mockStatic(Model.class);
                MockedStatic<ActiveWsClient> runtime =
                        mockStatic(ActiveWsClient.class, Answers.CALLS_REAL_METHODS)) {
            models.when(Model::getSingleton).thenReturn(model);
            runtime.when(ActiveWsClient::zapRuntimeAvailable).thenReturn(true);
            TransportChecker checker =
                    new TransportChecker(new ActiveWsClient(Duration.ofSeconds(1), true));
            HandshakeContext target =
                    new HandshakeContext(URI.create("wss://localhost:1/ws"), Map.of(), null);
            checker.check(target, 1, false);
            assertTrue(checker.getWarnings().toString().contains("SOCKS"));
        }
    }
}
