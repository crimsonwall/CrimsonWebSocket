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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.http.WebSocket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * A {@link WebSocket.Listener} that turns every callback into a {@link FrameEvent} and queues
 * it.
 *
 * <p>An {@link ActiveSession} reads the queue to build a reply. The listener assembles a
 * fragmented message before it queues one event.
 */
final class CollectingListener implements WebSocket.Listener {

    /** Most events kept before the listener aborts the socket. */
    static final int MAX_EVENTS = 1024;

    /** Largest assembled text message before the listener closes the socket. */
    static final int MAX_TEXT_CHARS = 8_000_000;

    /** Largest assembled binary message before the listener closes the socket. */
    static final int MAX_BINARY_BYTES = 8_000_000;

    private final LinkedBlockingQueue<FrameEvent> events = new LinkedBlockingQueue<>(MAX_EVENTS);
    private final StringBuilder textBuffer = new StringBuilder();
    private final ByteArrayOutputStream binaryBuffer = new ByteArrayOutputStream();
    private volatile boolean closed;

    /**
     * Takes the next event from the queue.
     *
     * @param timeoutMillis time to wait in milliseconds
     * @return the next event, or null on timeout
     * @throws InterruptedException when the wait is interrupted
     */
    FrameEvent poll(long timeoutMillis) throws InterruptedException {
        return events.poll(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS);
    }

    /** Removes every queued event so the next wait reads a new reply only. */
    void drain() {
        events.clear();
    }

    private void enqueue(WebSocket webSocket, FrameEvent event) {
        if (!events.offer(event)) {
            closed = true;
            webSocket.abort();
        }
    }

    @Override
    public void onOpen(WebSocket webSocket) {
        webSocket.request(1);
    }

    @Override
    public CompletionStage<?> onText(WebSocket webSocket, CharSequence data, boolean last) {
        if (closed) {
            return null;
        }
        textBuffer.append(data);
        if (textBuffer.length() > MAX_TEXT_CHARS) {
            textBuffer.setLength(0);
            closed = true;
            enqueue(webSocket, FrameEvent.error(new IOException("text message too large")));
            webSocket.sendClose(1009, "message too large");
            return null;
        }
        webSocket.request(1);
        if (last) {
            String text = textBuffer.toString();
            textBuffer.setLength(0);
            enqueue(webSocket, FrameEvent.text(text));
        }
        return null;
    }

    @Override
    public CompletionStage<?> onBinary(WebSocket webSocket, ByteBuffer data, boolean last) {
        if (closed) {
            return null;
        }
        byte[] chunk = new byte[data.remaining()];
        data.get(chunk);
        binaryBuffer.writeBytes(chunk);
        if (binaryBuffer.size() > MAX_BINARY_BYTES) {
            binaryBuffer.reset();
            closed = true;
            enqueue(webSocket, FrameEvent.error(new IOException("binary message too large")));
            webSocket.sendClose(1009, "message too large");
            return null;
        }
        webSocket.request(1);
        if (last) {
            byte[] bytes = binaryBuffer.toByteArray();
            binaryBuffer.reset();
            enqueue(webSocket, FrameEvent.binary(bytes));
        }
        return null;
    }

    @Override
    public CompletionStage<?> onClose(WebSocket webSocket, int statusCode, String reason) {
        closed = true;
        enqueue(webSocket, FrameEvent.close(statusCode, reason));
        return CompletableFuture.completedFuture(null);
    }

    @Override
    public void onError(WebSocket webSocket, Throwable error) {
        closed = true;
        enqueue(webSocket, FrameEvent.error(error));
    }

    /** Returns the UTF-8 byte length of a string, for logging and length checks. */
    static int utf8Length(String text) {
        return text.getBytes(StandardCharsets.UTF_8).length;
    }
}
