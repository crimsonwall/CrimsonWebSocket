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
package com.crimsonwall.crimsonwebsocket.capture;

import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import com.crimsonwall.crimsonwebsocket.active.HandshakeCapture;
import java.nio.charset.StandardCharsets;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketObserver;
import org.zaproxy.zap.extension.websocket.WebSocketProxy;

/** ZAP WebSocket observer that drops frames matched by a {@code drop} rule. */
public final class DropObserver implements WebSocketObserver {

    private final ExtensionCrimsonWebSocket extension;

    public DropObserver(ExtensionCrimsonWebSocket extension) {
        this.extension = extension;
    }

    @Override
    public int getObservingOrder() {
        return 100;
    }

    @Override
    public boolean onMessageFrame(int channelId, WebSocketMessage message) {
        // Check the exempt state first. It also records each fragment.
        if (message == null
                || extension.isDropExempt(message)
                || !extension.getStore().isCapturing()) {
            return true;
        }
        String payload = payload(message);
        if (payload == null) {
            return true;
        }
        String direction =
                message.getDirection() == WebSocketMessage.Direction.OUTGOING ? "c2s" : "s2c";
        return !extension.shouldDrop(channelId, direction, message.getOpcode(), payload);
    }

    private static String payload(WebSocketMessage message) {
        try {
            String readable = message.getReadablePayload();
            if (readable != null) {
                return readable;
            }
        } catch (Exception ignored) {
            // Fall back to raw bytes.
        }
        try {
            byte[] raw = message.getPayload();
            return raw == null ? null : new String(raw, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    public void onStateChange(WebSocketProxy.State state, WebSocketProxy proxy) {
        // No action.
    }
}
