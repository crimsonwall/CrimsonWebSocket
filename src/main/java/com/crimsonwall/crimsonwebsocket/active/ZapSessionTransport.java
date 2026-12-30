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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;
import org.zaproxy.zap.extension.websocket.WebSocketObserver;
import org.zaproxy.zap.extension.websocket.WebSocketProxy;
import org.zaproxy.zap.extension.websocket.client.HandshakeConfig;
import org.zaproxy.zap.extension.websocket.client.RequestOutOfScopeException;
import org.zaproxy.zap.extension.websocket.client.ServerConnectionEstablisher;

/** Active session transport backed by ZAP's own WebSocket client and network stack. */
final class ZapSessionTransport implements SessionTransport {

    private static final int MAX_EVENTS = 1024;
    private static final ServerConnectionEstablisher ESTABLISHER =
            new ServerConnectionEstablisher();

    private final WebSocketProxy proxy;
    private final WebSocketObserver observer;
    private final ArrayBlockingQueue<FrameEvent> events;
    private final AtomicBoolean closed = new AtomicBoolean();

    private ZapSessionTransport(
            WebSocketProxy proxy,
            WebSocketObserver observer,
            ArrayBlockingQueue<FrameEvent> events) {
        this.proxy = proxy;
        this.observer = observer;
        this.events = events;
    }

    /**
     * Opens a native ZAP WebSocket connection from a handshake context.
     *
     * @param context handshake context
     * @param timeout connect timeout (currently advisory; ZAP connection settings apply)
     * @return active session
     * @throws IOException when the handshake is rejected or fails
     */
    static ActiveSession open(HandshakeContext context, Duration timeout) throws IOException {
        HttpMessage message = ZapHandshakeBuilder.buildMessage(context);
        ArrayBlockingQueue<FrameEvent> events = new ArrayBlockingQueue<>(MAX_EVENTS);
        NativeObserver observer = new NativeObserver(events);
        HandshakeConfig config = new HandshakeConfig(message, false, false);
        config.addChannelObserver(observer);
        try {
            WebSocketProxy proxy;
            synchronized (ESTABLISHER) {
                proxy = ESTABLISHER.send(config);
            }
            return new ActiveSession(new ZapSessionTransport(proxy, observer, events));
        } catch (RequestOutOfScopeException e) {
            throw new IOException("handshake redirected out of scope: " + e.getMessage(), e);
        } catch (IOException | RuntimeException e) {
            int status = responseStatus(message);
            if (status > 0 && status != 101) {
                throw new ActiveWsClient.HandshakeRefusedException(
                        status, "handshake rejected: HTTP " + status, e);
            }
            if (e instanceof IOException io) {
                throw io;
            }
            throw new IOException(
                    "native handshake failed: "
                            + (e.getMessage() == null ? e.toString() : e.getMessage()),
                    e);
        }
    }

    private static int responseStatus(HttpMessage message) {
        try {
            if (message != null
                    && message.getResponseHeader() != null
                    && !message.getResponseHeader().isEmpty()) {
                return message.getResponseHeader().getStatusCode();
            }
        } catch (RuntimeException ignored) {
            // No response is available.
        }
        return -1;
    }

    @Override
    public boolean sendText(String text, boolean last, Duration timeout) {
        WebSocketMessageDTO dto = dto();
        if (dto == null) {
            return false;
        }
        String value = text == null ? "" : text;
        dto.setOutgoing(true);
        dto.setOpcode(WebSocketMessage.OPCODE_TEXT);
        dto.setPayload(value);
        dto.setPayloadLength(value.getBytes(StandardCharsets.UTF_8).length);
        return send(dto);
    }

    @Override
    public boolean sendBinary(byte[] data, Duration timeout) {
        WebSocketMessageDTO dto = dto();
        if (dto == null) {
            return false;
        }
        byte[] bytes = data == null ? new byte[0] : data;
        dto.setOutgoing(true);
        dto.setOpcode(WebSocketMessage.OPCODE_BINARY);
        dto.setPayload(bytes);
        dto.setPayloadLength(bytes.length);
        return send(dto);
    }

    private WebSocketMessageDTO dto() {
        if (proxy == null || !proxy.isConnected()) {
            return null;
        }
        try {
            return new WebSocketMessageDTO(proxy.getDTO());
        } catch (RuntimeException e) {
            return null;
        }
    }

    private boolean send(WebSocketMessageDTO dto) {
        try {
            proxy.sendAndNotify(dto, WebSocketProxy.Initiator.MANUAL_REQUEST);
            return true;
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    @Override
    public boolean isOpen() {
        return proxy != null && proxy.isConnected();
    }

    @Override
    public FrameEvent poll(long timeoutMillis) throws InterruptedException {
        return events.poll(Math.max(0L, timeoutMillis), TimeUnit.MILLISECONDS);
    }

    @Override
    public void drain() {
        events.clear();
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        try {
            if (proxy != null && proxy.isConnected()) {
                WebSocketMessageDTO dto = new WebSocketMessageDTO(proxy.getDTO());
                dto.setOutgoing(true);
                dto.setOpcode(WebSocketMessage.OPCODE_CLOSE);
                dto.setCloseCode(WebSocketMessage.STATUS_CODE_OK);
                dto.setPayloadLength(0);
                proxy.sendAndNotify(dto, WebSocketProxy.Initiator.MANUAL_REQUEST);
            }
        } catch (IOException | RuntimeException ignored) {
            // The server may already have closed the connection.
        }
        try {
            if (proxy != null && observer != null) {
                proxy.removeObserver(observer);
            }
        } catch (RuntimeException ignored) {
            // Observer cleanup is best effort.
        }
        try {
            if (proxy != null) {
                proxy.shutdown();
            }
        } catch (RuntimeException ignored) {
            // Shutdown is best effort.
        }
    }

    private static void enqueue(ArrayBlockingQueue<FrameEvent> queue, FrameEvent event) {
        if (!queue.offer(event)) {
            queue.clear();
            queue.offer(FrameEvent.error(new IOException("native frame queue overflow")));
        }
    }

    private static final class NativeObserver implements WebSocketObserver {
        private final ArrayBlockingQueue<FrameEvent> events;

        NativeObserver(ArrayBlockingQueue<FrameEvent> events) {
            this.events = events;
        }

        @Override
        public int getObservingOrder() {
            return 100;
        }

        @Override
        public boolean onMessageFrame(int channelId, WebSocketMessage message) {
            if (message == null || message.getDirection() != WebSocketMessage.Direction.INCOMING) {
                return true;
            }
            int opcode = message.getOpcode();
            if (opcode == WebSocketMessage.OPCODE_TEXT) {
                enqueue(events, FrameEvent.text(readable(message)));
            } else if (opcode == WebSocketMessage.OPCODE_BINARY) {
                byte[] payload = message.getPayload();
                enqueue(events, FrameEvent.binary(payload == null ? new byte[0] : payload));
            } else if (opcode == WebSocketMessage.OPCODE_CLOSE) {
                enqueue(events, FrameEvent.close(message.getCloseCode(), "peer closed"));
            }
            return true;
        }

        @Override
        public void onStateChange(WebSocketProxy.State state, WebSocketProxy proxy) {
            if (state == WebSocketProxy.State.CLOSED || state == WebSocketProxy.State.EXCLUDED) {
                enqueue(events, FrameEvent.close(1000, state.name()));
            }
        }

        private static String readable(WebSocketMessage message) {
            try {
                String value = message.getReadablePayload();
                if (value != null) {
                    return value;
                }
            } catch (Exception ignored) {
                // Fall back to raw bytes.
            }
            byte[] payload = message.getPayload();
            return payload == null ? "" : new String(payload, StandardCharsets.UTF_8);
        }
    }
}
