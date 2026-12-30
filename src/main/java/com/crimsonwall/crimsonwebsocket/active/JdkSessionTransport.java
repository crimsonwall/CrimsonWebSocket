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

import java.net.http.WebSocket;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Raw JDK WebSocket transport used outside ZAP and for explicit raw-wire tests. */
final class JdkSessionTransport implements SessionTransport {

    private final WebSocket socket;
    private final CollectingListener listener;

    JdkSessionTransport(WebSocket socket, CollectingListener listener) {
        this.socket = socket;
        this.listener = listener;
    }

    @Override
    public boolean sendText(String text, boolean last, Duration timeout) {
        return awaitSend(socket.sendText(text, last), timeout);
    }

    @Override
    public boolean sendBinary(byte[] data, Duration timeout) {
        return awaitSend(socket.sendBinary(ByteBuffer.wrap(data), true), timeout);
    }

    @Override
    public boolean isOpen() {
        return !socket.isOutputClosed() && !socket.isInputClosed();
    }

    @Override
    public FrameEvent poll(long timeoutMillis) throws InterruptedException {
        return listener.poll(timeoutMillis);
    }

    @Override
    public void drain() {
        listener.drain();
    }

    private static boolean awaitSend(CompletableFuture<WebSocket> future, Duration timeout) {
        try {
            future.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (ExecutionException | TimeoutException | RuntimeException e) {
            return false;
        }
    }

    @Override
    public void close() {
        if (!socket.isOutputClosed()) {
            try {
                awaitSend(
                        socket.sendClose(
                                WebSocket.NORMAL_CLOSURE,
                                "crimsonwebsocket active test done"),
                        Duration.ofSeconds(1));
            } catch (RuntimeException e) {
                // The peer may already be closed.
            }
        }
    }
}
