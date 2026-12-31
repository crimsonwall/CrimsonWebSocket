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
package com.crimsonwall.crimsonwebsocket.websocketfuzz;

import com.crimsonwall.crimsonwebsocket.mutation.MutationMode;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;

/** Pure metadata and factory for the Crimson mutation processor. */
public final class CrimsonFuzzerMessageProcessorUIHandler {

    public boolean isEnabled(WebSocketMessageDTO message) {
        if (message == null) {
            return false;
        }
        Integer opcode = message.getOpcode();
        return opcode == null || opcode == WebSocketMessage.OPCODE_TEXT;
    }

    public Class<WebSocketMessageDTO> getMessageType() {
        return WebSocketMessageDTO.class;
    }

    public String getName() {
        return "Crimson WebSocket mutation";
    }

    public CrimsonFuzzerMessageProcessorUIPanel createPanel() {
        return new CrimsonFuzzerMessageProcessorUIPanel();
    }

    public boolean isDefault() {
        return false;
    }

    public CrimsonFuzzerMessageProcessorUI createDefault() {
        return new CrimsonFuzzerMessageProcessorUI(
                new CrimsonFuzzerMessageProcessor(MutationMode.TYPE_CONFUSION, ""));
    }
}
