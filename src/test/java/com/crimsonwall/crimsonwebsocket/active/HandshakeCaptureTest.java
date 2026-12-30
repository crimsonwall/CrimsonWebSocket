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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

class HandshakeCaptureTest {

    private static HttpMessage upgrade(String headerLines) throws Exception {
        String raw =
                "GET https://crimsonwall.com/ws?room=1 HTTP/1.1\r\n"
                        + "Host: crimsonwall.com\r\n"
                        + "Upgrade: websocket\r\n"
                        + "Connection: Upgrade\r\n"
                        + "Sec-WebSocket-Key: CW-KEY\r\n"
                        + "Sec-WebSocket-Version: 13\r\n"
                        + headerLines
                        + "\r\n";
        return new HttpMessage(new HttpRequestHeader(raw));
    }

    @Test
    void readsOriginCookieAndTokenHeaders() throws Exception {
        HttpMessage message =
                upgrade(
                        "Origin: https://crimsonwall.com\r\n"
                                + "Cookie: session=CW-SESSION\r\n"
                                + "Authorization: Bearer CW-TOKEN\r\n"
                                + "X-Api-Token: CW-API\r\n"
                                + "Accept-Language: en\r\n");
        HandshakeContext context =
                HandshakeCapture.fromMessage("wss://crimsonwall.com/ws?room=1", message);

        assertEquals("https://crimsonwall.com", context.getOrigin());
        assertEquals("wss://crimsonwall.com/ws?room=1", context.getUri().toString());
        assertEquals("session=CW-SESSION", context.getHeaders().get("Cookie"));
        assertEquals("Bearer CW-TOKEN", context.getHeaders().get("Authorization"));
        assertEquals("CW-API", context.getHeaders().get("X-Api-Token"));
    }

    @Test
    void skipsHopAndUnrelatedHeaders() throws Exception {
        HandshakeContext context =
                HandshakeCapture.fromMessage(
                        null, upgrade("Origin: https://crimsonwall.com\r\nAccept-Language: en\r\n"));
        assertFalse(context.getHeaders().containsKey("Host"));
        assertFalse(context.getHeaders().containsKey("Upgrade"));
        assertFalse(context.getHeaders().containsKey("Connection"));
        assertFalse(context.getHeaders().containsKey("Sec-WebSocket-Key"));
        assertFalse(context.getHeaders().containsKey("Accept-Language"));
        assertFalse(context.getHeaders().containsKey("Origin"));
        assertTrue(context.getUri().toString().startsWith("wss://crimsonwall.com/ws"));
    }

    @Test
    void missingOriginGivesNullOrigin() throws Exception {
        HandshakeContext context = HandshakeCapture.fromMessage(null, upgrade("Cookie: a=b\r\n"));
        assertNull(context.getOrigin());
        assertEquals("a=b", context.getHeaders().get("Cookie"));
    }

    @Test
    void nullMessageGivesNull() {
        assertNull(HandshakeCapture.fromMessage("wss://crimsonwall.com/ws", null));
    }

    @Test
    void mergeToAnotherHostDropsCapturedCredentialsAndOrigin() {
        HandshakeContext captured =
                new HandshakeContext(
                        URI.create("wss://crimsonwall.com/ws"),
                        Map.of("Cookie", "session=CW-A"),
                        "https://crimsonwall.com");
        HandshakeContext changed =
                HandshakeCapture.merge(captured, "wss://crimson-other.crimsonwall.com/ws", null, null, null);
        assertTrue(changed.getHeaders().isEmpty());
        assertNull(changed.getOrigin());
    }

    @Test
    void withHeaderReplacesADifferentCaseHeader() {
        HandshakeContext context =
                new HandshakeContext(
                        URI.create("wss://crimsonwall.com/ws"),
                        Map.of("cookie", "session=CW-A"),
                        null);
        HandshakeContext changed = context.withHeader("Cookie", "session=CW-B");
        assertEquals(1, changed.getHeaders().size());
        assertEquals("session=CW-B", changed.getHeaders().get("Cookie"));
    }

    @Test
    void downgradeKeepsTheOriginalEffectivePort() {
        HandshakeContext context =
                new HandshakeContext(URI.create("wss://crimsonwall.com/ws"), Map.of(), null);
        assertEquals("ws://crimsonwall.com:443/ws", context.withScheme("ws").getUri().toString());
    }

    @Test
    void toWsUriMapsHttpSchemesAndPreservesEncoding() {
        assertEquals(
                "wss://crimsonwall.com/ws%2Froom?token=a%26b%3Dc",
                HandshakeCapture.toWsUri(
                                "https://crimsonwall.com/ws%2Froom?token=a%26b%3Dc")
                        .toString());
        assertEquals(
                "ws://crimsonwall.com/ws",
                HandshakeCapture.toWsUri("http://crimsonwall.com/ws").toString());
    }

    @Test
    void fromMessageMapsAnHttpChannelUrlToWs() throws Exception {
        HttpMessage message = upgrade("Cookie: session=CW-1\r\n");
        HandshakeContext context =
                HandshakeCapture.fromMessage("http://crimsonwall.com/ws", message);
        assertEquals("ws://crimsonwall.com/ws", context.getUri().toString());
    }

    @Test
    void withoutCredentialsRemovesUrlTokensButKeepsSubprotocol() {
        HandshakeContext context =
                new HandshakeContext(
                        URI.create(
                                "wss://crimsonwall.com/ws%2Froom?room=1&access_token=CW-T"),
                        Map.of(
                                "Cookie", "session=CW-1",
                                "Sec-WebSocket-Protocol", "graphql-transport-ws"),
                        "https://crimsonwall.com");
        HandshakeContext stripped = context.withoutHeaders();
        assertEquals("wss://crimsonwall.com/ws%2Froom?room=1", stripped.getUri().toString());
        assertEquals(
                "graphql-transport-ws", stripped.getHeaders().get("Sec-WebSocket-Protocol"));
        assertTrue(stripped.getHeaders().get("Cookie") == null);
        assertFalse(stripped.hasCredentials());
    }

    @Test
    void downgradeKeepsRawPathAndQuery() {
        HandshakeContext context =
                new HandshakeContext(
                        URI.create("wss://crimsonwall.com/ws%2Froom?x=a%26b%3Dc%2Bd"),
                        Map.of(),
                        null);
        assertEquals(
                "ws://crimsonwall.com:443/ws%2Froom?x=a%26b%3Dc%2Bd",
                context.withScheme("ws").getUri().toString());
        assertEquals(
                "ws://crimsonwall.com:80/ws%2Froom?x=a%26b%3Dc%2Bd",
                context.withSchemeAndPort("ws", 80).getUri().toString());
    }

    @Test
    void subprotocolOnlyIsNotACredential() {
        HandshakeContext context =
                new HandshakeContext(
                        URI.create("ws://crimsonwall.com/ws"),
                        Map.of("Sec-WebSocket-Protocol", "mqtt"),
                        null);
        assertFalse(context.hasCredentials());
    }
}
