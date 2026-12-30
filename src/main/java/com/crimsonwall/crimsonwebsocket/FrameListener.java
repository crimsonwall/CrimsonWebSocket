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

import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketProxy;
import org.zaproxy.zap.extension.websocket.WebSocketSenderListener;

/** Forwards every WebSocket frame and state change to the extension. */
public final class FrameListener implements WebSocketSenderListener {

    private final ExtensionCrimsonWebSocket extension;

    /**
     * Creates the listener.
     *
     * @param extension owner extension
     */
    public FrameListener(ExtensionCrimsonWebSocket extension) {
        this.extension = extension;
    }

    @Override
    public int getListenerOrder() {
        return 100;
    }

    @Override
    public void onMessageFrame(
            int channelId, WebSocketMessage message, WebSocketProxy.Initiator initiator) {
        extension.onMessageFrame(channelId, message, initiator);
    }

    @Override
    public void onStateChange(WebSocketProxy.State state, WebSocketProxy proxy) {
        extension.onStateChange(state, proxy);
    }
}
