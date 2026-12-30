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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

class ZapHandshakeBuilderTest {

    @Test
    void buildsNativeUpgradeMessageFromContext() throws Exception {
        HandshakeContext context =
                new HandshakeContext(
                        URI.create("wss://crimsonwall.com/ws?token=CW-T&x=1"),
                        Map.of(
                                "Cookie", "session=CW-ORIGINAL",
                                "Authorization", "Bearer CW-A",
                                "Sec-WebSocket-Protocol", "graphql-transport-ws",
                                "X-Custom", "value",
                                "Host", "wrong.example"),
                        "https://crimsonwall.com");
        HttpMessage message = ZapHandshakeBuilder.buildMessage(context);
        assertEquals("GET", message.getRequestHeader().getMethod());
        assertEquals(
                "https", message.getRequestHeader().getURI().getScheme());
        assertEquals("/ws", message.getRequestHeader().getURI().getPath());
        assertTrue(message.getRequestHeader().getURI().getQuery().contains("token=CW-T"));
        assertTrue(
                message.getRequestHeader().getHeader("Host").startsWith("crimsonwall.com"),
                message.getRequestHeader().getHeader("Host"));
        assertEquals("websocket", message.getRequestHeader().getHeader("Upgrade"));
        assertEquals("13", message.getRequestHeader().getHeader("Sec-WebSocket-Version"));
        assertNotNull(message.getRequestHeader().getHeader("Sec-WebSocket-Key"));
        assertEquals("https://crimsonwall.com", message.getRequestHeader().getHeader("Origin"));
        assertEquals("session=CW-ORIGINAL", message.getRequestHeader().getHeader("Cookie"));
        assertEquals(
                "graphql-transport-ws",
                message.getRequestHeader().getHeader("Sec-WebSocket-Protocol"));
        assertEquals("value", message.getRequestHeader().getHeader("X-Custom"));
    }

    @Test
    void buildsHttpMessageForLogoutAndSkipsWebSocketHeaders() throws Exception {
        HttpMessage message =
                ZapHandshakeBuilder.buildHttpMessage(
                        "POST",
                        URI.create("https://crimsonwall.com/logout"),
                        Map.of(
                                "Cookie", "session=CW-ORIGINAL",
                                "Sec-WebSocket-Protocol", "chat",
                                "Upgrade", "websocket",
                                "Connection", "Upgrade",
                                "X-Trace", "1"),
                        "https://crimsonwall.com");
        assertEquals("POST", message.getRequestHeader().getMethod());
        assertEquals("https://crimsonwall.com/logout", message.getRequestHeader().getURI().toString());
        assertEquals("session=CW-ORIGINAL", message.getRequestHeader().getHeader("Cookie"));
        assertEquals("1", message.getRequestHeader().getHeader("X-Trace"));
        assertFalse(message.getRequestHeader().getHeader("Upgrade") != null
                && message.getRequestHeader().getHeader("Upgrade").equalsIgnoreCase("websocket"));
        assertEquals(null, message.getRequestHeader().getHeader("Sec-WebSocket-Protocol"));
    }

    @Test
    void insecureTlsForcesRawTransport() {
        ActiveWsClient raw = new ActiveWsClient(Duration.ofSeconds(2), true, true);
        assertFalse(raw.isUsingNativeTransport());
        assertTrue(raw.isInsecureTls());
    }
}
