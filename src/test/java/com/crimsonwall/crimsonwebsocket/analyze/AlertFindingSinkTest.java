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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

class AlertFindingSinkTest {

    @Test
    void manualFindingGetsAnHttpMessageAndSiteTreeUri() {
        AlertFindingSink sink = new AlertFindingSink(null, finding -> {});
        Finding finding =
                Finding.builder("cswsh-forged-origin", Severity.HIGH)
                        .title("CW-title")
                        .description("CW-description")
                        .evidence("Origin: https://crimson-attacker.crimsonwall.com")
                        .attack("Origin: https://crimson-attacker.crimsonwall.com")
                        .cwe(346)
                        .wascId(20)
                        .uri("wss://crimsonwall.com/ws?room=1")
                        .requestHeaders(Map.of("Cookie", "session=CW-1"))
                        .origin("https://crimsonwall.com")
                        .build();

        Alert alert = sink.buildAlert(finding);

        assertNotNull(alert.getMessage());
        assertEquals("https://crimsonwall.com/ws?room=1", alert.getUri());
        assertEquals("https://crimsonwall.com/ws?room=1", alert.getMessage().getRequestHeader().getURI().toString());
        assertEquals(60202, alert.getPluginId());
        assertEquals(finding.getEvidence(), alert.getEvidence());
        assertEquals(finding.getAttack(), alert.getAttack());
        assertTrue(alert.getSolution().contains("Origin"));
        assertTrue(alert.getReference().contains("WSTG"));
        assertEquals("WSTG-CLNT-10", alert.getTags().get("WSTG"));
        assertTrue(alert.getTags().containsKey("OWASP"));
    }

    @Test
    void capturedHandshakeMessageIsUsedForTheAlert() throws Exception {
        HttpMessage message =
                new HttpMessage(
                        new HttpRequestHeader(
                                "GET http://crimsonwall.com/ws HTTP/1.1\r\n"
                                        + "Host: crimsonwall.com\r\n\r\n"));
        AlertFindingSink sink = new AlertFindingSink(null, finding -> {});
        sink.setHandshakeResolver(
                channelId ->
                        new AlertFindingSink.AlertTarget(
                                "ws://crimsonwall.com/ws", message, null));
        Finding finding =
                Finding.builder("cleartext-transport", Severity.MEDIUM)
                        .title("CW")
                        .channelId(4)
                        .build();

        Alert alert = sink.buildAlert(finding);

        assertSame(message, alert.getMessage());
        assertEquals("http://crimsonwall.com/ws", alert.getUri());
    }

    @Test
    void equalFindingsOnDifferentFramesRaiseOneAlertAndKeepACount() {
        List<Finding> alerts = new ArrayList<>();
        AlertFindingSink sink = new AlertFindingSink(null, alerts::add);
        Finding first =
                Finding.builder("sensitive-value-in-frame", Severity.LOW)
                        .title("CW")
                        .channelId(1)
                        .frameId(10)
                        .evidence("token=CW-SAME")
                        .build();
        Finding second =
                Finding.builder("sensitive-value-in-frame", Severity.LOW)
                        .title("CW")
                        .channelId(1)
                        .frameId(11)
                        .evidence("token=CW-SAME")
                        .build();

        sink.add(first);
        sink.add(second);

        assertEquals(1, alerts.size());
        assertEquals(1, sink.findings().size());
        assertEquals(2, sink.findings().get(0).getCount());
        assertEquals(2, sink.countFor("sensitive-value-in-frame", 1, "token=CW-SAME"));
    }

    @Test
    void addWithoutAlertRecordsOnceAndDoesNotCallAlertRaiser() {
        List<Finding> alerts = new ArrayList<>();
        AlertFindingSink sink = new AlertFindingSink(null, alerts::add);
        Finding finding =
                Finding.builder("sensitive-value-in-frame", Severity.LOW)
                        .title("CW")
                        .channelId(2)
                        .evidence("token=CW-1")
                        .build();
        assertTrue(sink.addWithoutAlert(finding));
        assertFalse(sink.addWithoutAlert(finding));
        assertTrue(alerts.isEmpty());
        assertEquals(1, sink.findings().size());
        assertEquals(2, sink.findings().get(0).getCount());
    }
}
