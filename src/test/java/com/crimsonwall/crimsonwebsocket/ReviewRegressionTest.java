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
package com.crimsonwall.crimsonwebsocket;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.when;

import com.crimsonwall.crimsonwebsocket.analyze.AlertFindingSink;
import com.crimsonwall.crimsonwebsocket.capture.DropObserver;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzTarget;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.SecretMask;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import com.crimsonwall.crimsonwebsocket.mutation.MutationEngine;
import com.crimsonwall.crimsonwebsocket.mutation.MutationMode;
import com.crimsonwall.crimsonwebsocket.protocol.StompDecoder;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketProxy;

/** Regression tests for the review findings. */
class ReviewRegressionTest {

    @Test
    void sinkDoesNotHoldItsLockWhileItRaisesTheAlert() {
        AlertFindingSink[] holder = new AlertFindingSink[1];
        boolean[] otherThreadGotIn = new boolean[1];
        holder[0] =
                new AlertFindingSink(
                        null,
                        finding -> {
                            // The Swing thread reads the findings while ZAP raises the alert.
                            CountDownLatch done = new CountDownLatch(1);
                            Thread reader =
                                    new Thread(
                                            () -> {
                                                holder[0].findings();
                                                done.countDown();
                                            });
                            reader.setDaemon(true);
                            reader.start();
                            try {
                                otherThreadGotIn[0] = done.await(3, TimeUnit.SECONDS);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            }
                        });
        holder[0].add(Finding.builder("crimson-check", Severity.LOW).title("CW").build());
        assertTrue(otherThreadGotIn[0]);
    }

    @Test
    void unfinishedAndFragmentedMessagesAreNeverDropped() {
        ExtensionCrimsonWebSocket extension = new ExtensionCrimsonWebSocket();
        extension.getStore().setCapturing(true);
        WebSocketMessage message = mock(WebSocketMessage.class);
        when(message.isFinished()).thenReturn(false);
        DropObserver observer = new DropObserver(extension);
        assertTrue(observer.onMessageFrame(1, message));
        verify(message, never()).getReadablePayload();
        // The last fragment of the same message is exempt as well.
        when(message.isFinished()).thenReturn(true);
        assertTrue(extension.isDropExempt(message));
    }

    @Test
    void jsonRuleDoesNotNestTheMessage() {
        RuleEngine engine = new RuleEngine();
        engine.setFromJson(
                "[{\"id\":\"r\",\"action\":{\"type\":\"setJson\",\"path\":\"payload.a\","
                        + "\"value\":\"CW\"}}]");
        String frame = "{\"id\":\"1\",\"type\":\"subscribe\",\"payload\":{\"a\":\"x\"}}";
        assertEquals(
                "{\"id\":\"1\",\"type\":\"subscribe\",\"payload\":{\"a\":\"CW\"}}",
                engine.apply(frame, 1, "c2s", 1).getPayload());
    }

    @Test
    void structuralMutationAndFuzzKeepTheSignalRRecord() {
        String frame = "{\"type\":1,\"target\":\"Get\",\"arguments\":[{\"a\":\"x\"}]}\u001e";
        String mutated = MutationEngine.mutate(frame, "arguments[0].a", MutationMode.NULL_VALUE);
        assertEquals(
                "{\"type\":1,\"target\":\"Get\",\"arguments\":[{\"a\":null}]}\u001e", mutated);
        assertEquals(
                "{\"type\":1,\"target\":\"CW-T\",\"arguments\":[{\"a\":\"x\"}]}\u001e",
                FuzzTarget.jsonPath("target").apply(frame, "CW-T"));
    }

    @Test
    void stompEncodeKeepsTheNulByteAndLineEnds() {
        String frame =
                "SEND\r\ndestination:/q\r\ncontent-length:9\r\n\r\n{\"a\":\"x\"}\u0000";
        assertEquals(
                "SEND\r\ndestination:/q\r\ncontent-length:11\r\n\r\n{\"a\":\"CW1\"}\u0000",
                new StompDecoder().encode(frame, "{\"a\":\"CW1\"}"));
    }

    @Test
    void maskHidesBearerAndQuotedSecrets() {
        assertFalse(SecretMask.maskText("{\"authorization\":\"Bearer CW-abc\"}").contains("CW-abc"));
        assertFalse(SecretMask.maskText("{\"token\":\"Bearer CW-abc\"}").contains("CW-abc"));
        assertFalse(SecretMask.maskText("{\"password\":\"CW pass word\"}").contains("word\"}"));
    }

    @Test
    void jsonNodesShareTheSourceText() {
        String text = "[".repeat(200) + "1" + "]".repeat(200);
        JsonText.Node root = JsonText.parse(text);
        assertEquals(text, root.getRaw());
        // A nested node must hold the same text object, not a copy of its part.
        JsonText.Node node = root;
        while (node.isArray()) {
            node = node.getElements().get(0);
            assertSame(root.source(), node.source());
        }
    }

    @Test
    void fragmentsDoNotReachTheStore() {
        ExtensionCrimsonWebSocket extension = new ExtensionCrimsonWebSocket();
        extension.getStore().setCapturing(true);
        WebSocketMessage message = mock(WebSocketMessage.class);
        when(message.isFinished()).thenReturn(false);
        extension.onMessageFrame(1, message, WebSocketProxy.Initiator.PROXY);
        verify(message, never()).getReadablePayload();
        assertTrue(extension.getStore().list(1, 0L, 10).isEmpty());
    }
}
