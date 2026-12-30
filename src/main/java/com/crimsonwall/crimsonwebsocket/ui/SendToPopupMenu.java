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
package com.crimsonwall.crimsonwebsocket.ui;

import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import com.crimsonwall.crimsonwebsocket.active.HandshakeCapture;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;
import org.zaproxy.zap.extension.websocket.ui.WebSocketMessagesPopupMenuItem;
import org.zaproxy.zap.extension.websocket.ui.WebSocketMessagesView;

/**
 * Popup menu item on the WebSockets tab. It sends the selected message to one CrimsonWebSocket
 * tab. The item shows only when one row is selected.
 */
@SuppressWarnings("serial")
public final class SendToPopupMenu extends WebSocketMessagesPopupMenuItem {

    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger(SendToPopupMenu.class);

    /** The tab that gets the message. */
    public enum Target {
        COMPOSER("crimsonwebsocket.popup.composer"),
        FUZZER("crimsonwebsocket.popup.fuzzer"),
        ACTIVE("crimsonwebsocket.popup.active");

        private final String key;

        Target(String key) {
            this.key = key;
        }

        String text() {
            return Msg.get(key);
        }
    }

    private final transient ExtensionCrimsonWebSocket extension;
    private final Target target;

    /**
     * Creates the menu item.
     *
     * @param extension the extension that owns the tabs
     * @param target the tab that gets the message
     */
    public SendToPopupMenu(ExtensionCrimsonWebSocket extension, Target target) {
        super(target.text());
        this.extension = extension;
        this.target = target;
    }

    @Override
    protected String getMenuText() {
        // The parent constructor calls this method before target is set.
        // The parent constructor already set the text from the super argument.
        return getText();
    }

    @Override
    protected String getInvokerName() {
        return WebSocketMessagesView.PANEL_NAME;
    }

    @Override
    protected void performAction() {
        WebSocketMessageDTO message = getSelectedMessageDTO();
        if (message == null || message.getChannel() == null) {
            return;
        }
        WebSocketChannelDTO channel = message.getChannel();
        if (channel.getId() == null) {
            return;
        }
        int channelId = channel.getId();
        String payload = payloadOf(message);
        boolean outgoing = Boolean.TRUE.equals(message.isOutgoing());
        try {
            switch (target) {
                case COMPOSER:
                    int opcode = message.getOpcode() == null ? 1 : message.getOpcode();
                    extension.sendToComposer(
                            channelId, outgoing ? "c2s" : "s2c", payload, opcode);
                    break;
                case FUZZER:
                    extension.sendToFuzzer(channelId, wsUrl(channel), payload);
                    break;
                case ACTIVE:
                    extension.sendToActiveTests(channelId);
                    break;
                default:
                    break;
            }
        } catch (RuntimeException e) {
            LOGGER.warn("Cannot send the message to {}", target, e);
        }
    }

    private static String wsUrl(WebSocketChannelDTO channel) {
        String url = channel.getUrl();
        if (url == null || url.isBlank()) {
            return url;
        }
        try {
            return HandshakeCapture.toWsUri(url).toString();
        } catch (RuntimeException e) {
            return url;
        }
    }

    /** Reads the payload as text, or as base64 for a binary frame. */
    static String payloadOf(WebSocketMessageDTO message) {
        Integer opcode = message.getOpcode();
        if (opcode != null && opcode == 2) {
            try {
                Object payload = message.getPayload();
                if (payload instanceof byte[] bytes) {
                    return java.util.Base64.getEncoder().encodeToString(bytes);
                }
            } catch (Exception e) {
                LOGGER.debug("Payload is not readable binary", e);
            }
        }
        try {
            String readable = message.getReadablePayload();
            if (readable != null) {
                return readable;
            }
        } catch (Exception e) {
            LOGGER.debug("Payload is not readable text", e);
        }
        String text = message.getPayloadAsString();
        return text == null ? "" : text;
    }
}
