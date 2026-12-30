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
package com.crimsonwall.crimsonwebsocket.protocol;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.fuzz.FuzzTarget;
import org.junit.jupiter.api.Test;

class ProtocolDecodersTest {

    @Test
    void socketIoBodyAndTypeDecode() {
        DecodedMessage message = ProtocolDecoders.decode("42[\"message\",{\"id\":7,\"text\":\"hi\"}]");
        assertNotNull(message);
        assertEquals("socket.io", message.getProtocol());
        assertEquals("message", message.getType());
        assertEquals("7", message.getCorrelationId());
        assertEquals("{\"id\":7,\"text\":\"hi\"}", message.getJsonBody());
    }

    @Test
    void fuzzTargetWorksInsideSocketIoFrame() {
        String changed =
                FuzzTarget.jsonPath("text")
                        .apply("42[\"message\",{\"id\":7,\"text\":\"hi\"}]", "CW-PAYLOAD");
        assertTrue(changed.startsWith("42[\"message\",{\"id\":7,\"text\":"), changed);
        assertTrue(changed.contains("CW-PAYLOAD"), changed);
    }

    @Test
    void stompSignalRGraphQLAndJsonRpcDecode() {
        DecodedMessage stomp =
                ProtocolDecoders.decode("SEND\ndestination:/queue/a\n\n{\"id\":1}");
        assertNotNull(stomp);
        assertEquals("stomp", stomp.getProtocol());
        assertEquals("SEND", stomp.getType());
        assertEquals("{\"id\":1}", stomp.getJsonBody());

        DecodedMessage signalr =
                ProtocolDecoders.decode(
                        "{\"type\":1,\"target\":\"Send\",\"arguments\":[{\"id\":1}]}");
        assertNotNull(signalr);
        assertEquals("signalr", signalr.getProtocol());
        assertEquals("Send", signalr.getType());
        assertEquals("{\"id\":1}", signalr.getJsonBody());

        DecodedMessage graphql =
                ProtocolDecoders.decode(
                        "{\"type\":\"subscribe\",\"id\":\"1\",\"payload\":{\"query\":\"{a}\"}}");
        assertNotNull(graphql);
        assertEquals("graphql-ws", graphql.getProtocol());
        assertEquals("subscribe", graphql.getType());

        DecodedMessage rpc =
                ProtocolDecoders.decode(
                        "{\"jsonrpc\":\"2.0\",\"id\":\"9\",\"method\":\"getUser\"}");
        assertNotNull(rpc);
        assertEquals("json-rpc", rpc.getProtocol());
        assertEquals("getUser", rpc.getType());
        assertEquals("9", rpc.getCorrelationId());
    }

    @Test
    void correlationIdsCoverProtocolsAndPlainJson() {
        assertEquals(
                "9",
                ProtocolDecoders.correlationId(
                        "{\"jsonrpc\":\"2.0\",\"id\":\"9\",\"method\":\"getUser\"}"));
        assertEquals(
                "1",
                ProtocolDecoders.correlationId("421[\"event\",{\"id\":7}]"));
        assertEquals("12", ProtocolDecoders.correlationId("{\"id\":12,\"text\":\"hi\"}"));
        assertEquals(
                "sub-1",
                ProtocolDecoders.correlationId(
                        "{\"type\":\"subscribe\",\"id\":\"sub-1\",\"payload\":{\"query\":\"{a}\"}}"));
    }

    @Test
    void unsolicitedNotificationsAreRecognised() {
        assertTrue(
                ProtocolDecoders.isUnsolicited(
                        "{\"jsonrpc\":\"2.0\",\"method\":\"notify\",\"params\":{}}"));
        assertTrue(ProtocolDecoders.isUnsolicited("{\"type\":\"connection_ack\"}"));
        assertTrue(ProtocolDecoders.isUnsolicited("42[\"event\",{\"id\":7}]"));
        assertTrue(ProtocolDecoders.isUnsolicited("{\"type\":6}"));
        assertTrue(
                ProtocolDecoders.isUnsolicited(
                        "{\"type\":1,\"target\":\"Update\",\"arguments\":[]}"));
        assertTrue(
                !ProtocolDecoders.isUnsolicited(
                        "{\"jsonrpc\":\"2.0\",\"id\":\"9\",\"result\":\"ok\"}"));
        assertTrue(
                !ProtocolDecoders.isUnsolicited(
                        "{\"type\":3,\"invocationId\":\"9\",\"result\":\"ok\"}"));
    }
}
